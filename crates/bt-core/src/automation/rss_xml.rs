use serde::{Deserialize, Serialize};

use super::AutomationError;

pub(super) const MAX_XML_DEPTH: usize = 64;
const MAX_RSS_ITEMS: usize = 4_096;

/// Parsed item from either RSS 2.0 (`<item>`) or Atom (`<entry>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssFeedItem {
    pub guid: String,
    pub title: String,
    pub link: String,
    pub enclosure_url: Option<String>,
    pub enclosure_type: Option<String>,
    pub pub_date: Option<String>,
}

impl RssFeedItem {
    /// Returns the preferred download target (`enclosure_url` if non-empty, else `link`).
    #[must_use]
    pub fn download_url(&self) -> Option<&str> {
        if let Some(ref enc) = self.enclosure_url
            && !enc.trim().is_empty()
        {
            return Some(enc.trim());
        }
        let lnk = self.link.trim();
        if lnk.is_empty() { None } else { Some(lnk) }
    }

    /// Returns the deduplication GUID (falling back to `download_url()` or `title`).
    #[must_use]
    pub fn dedup_key(&self) -> String {
        let g = self.guid.trim();
        if !g.is_empty() {
            return g.to_owned();
        }
        if let Some(url) = self.download_url() {
            return url.to_owned();
        }
        format!("title:{}", self.title.trim())
    }
}

/// Clean-room `#![forbid(unsafe_code)]` RSS 2.0 & Atom XML parser.
///
/// Enforces strict `max_bytes` feed ceiling (`2 MiB` default), rejects `<!DOCTYPE` / `<!ENTITY`
/// declarations to prevent XXE / billion-laughs entity expansion, handles `<![CDATA[...]]>`,
/// and performs single-pass decoding of standard XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`,
/// `&apos;`, numeric `&#...;` / `&#x...;`).
pub fn parse_rss_or_atom(
    raw: &[u8],
    max_bytes: usize,
) -> Result<Vec<RssFeedItem>, AutomationError> {
    if raw.len() > max_bytes {
        return Err(AutomationError::FeedTooLarge {
            size: raw.len(),
            limit: max_bytes,
        });
    }
    if raw.contains(&0) {
        return Err(AutomationError::UnsafeXmlRejected(
            "embedded NUL byte in XML payload".to_owned(),
        ));
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| AutomationError::InvalidFeedXml("XML feed is not valid UTF-8".to_owned()))?;
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text);

    let mut parser = RssXmlParser::default();
    stream_parse_xml_safe(trimmed, &mut parser)?;
    Ok(parser.items)
}

#[derive(Default)]
struct RssXmlParser {
    items: Vec<RssFeedItem>,
    stack: Vec<String>,
    cur_item: Option<ItemBuilder>,
    in_item_tag: Option<String>,
}

impl RssXmlParser {
    fn on_start_tag(
        &mut self,
        local_name: &str,
        attrs: &[(String, String)],
        self_closing: bool,
    ) -> Result<(), AutomationError> {
        if self.stack.len() >= MAX_XML_DEPTH {
            return Err(AutomationError::InvalidFeedXml(format!(
                "XML nesting exceeded max depth {MAX_XML_DEPTH}"
            )));
        }
        let tag_l = local_name.to_ascii_lowercase();
        if self.cur_item.is_none() && (tag_l == "item" || tag_l == "entry") {
            self.cur_item = Some(ItemBuilder::default());
            self.in_item_tag = None;
        } else if let Some(ref mut item) = self.cur_item {
            if tag_l == "enclosure" {
                if let Some(u) = find_attr_ci(attrs, "url") {
                    item.enclosure_url = Some(u.to_owned());
                }
                if let Some(t) = find_attr_ci(attrs, "type") {
                    item.enclosure_type = Some(t.to_owned());
                }
            } else if tag_l == "link"
                && let Some(href) = find_attr_ci(attrs, "href")
            {
                let rel = find_attr_ci(attrs, "rel").unwrap_or("");
                let ty = find_attr_ci(attrs, "type").unwrap_or("");
                let is_enclosure = rel.eq_ignore_ascii_case("enclosure")
                    || ty.eq_ignore_ascii_case("application/x-bittorrent")
                    || href.starts_with("magnet:")
                    || href.to_ascii_lowercase().ends_with(".torrent");
                if is_enclosure {
                    item.enclosure_url = Some(href.to_owned());
                    if !ty.is_empty() {
                        item.enclosure_type = Some(ty.to_owned());
                    }
                } else if item.link.is_empty() || rel.eq_ignore_ascii_case("alternate") {
                    item.link = href.to_owned();
                }
            }
            if !self_closing {
                self.in_item_tag = Some(tag_l.clone());
            }
        }
        if !self_closing {
            self.stack.push(tag_l);
        }
        Ok(())
    }

    fn on_end_tag(&mut self, local_name: &str) -> Result<(), AutomationError> {
        let tag_l = local_name.to_ascii_lowercase();
        if self.stack.last().is_some_and(|top| top == &tag_l) {
            self.stack.pop();
        } else if let Some(pos) = self.stack.iter().rposition(|t| t == &tag_l) {
            self.stack.truncate(pos);
        }
        self.in_item_tag = None;
        if (tag_l == "item" || tag_l == "entry")
            && let Some(builder) = self.cur_item.take()
        {
            if self.items.len() >= MAX_RSS_ITEMS {
                return Err(AutomationError::InvalidFeedXml(format!(
                    "RSS item count exceeded limit {MAX_RSS_ITEMS}"
                )));
            }
            self.items.push(builder.finish());
        }
        Ok(())
    }

    fn on_text(&mut self, chunk: &str) {
        if let (Some(item), Some(tag)) = (self.cur_item.as_mut(), self.in_item_tag.as_deref()) {
            match tag {
                "title" => item.title.push_str(chunk),
                "link" => item.link.push_str(chunk),
                "guid" | "id" => item.guid.push_str(chunk),
                "pubdate" | "updated" | "published" => item.pub_date.push_str(chunk),
                _ => {}
            }
        }
    }
}

#[derive(Default)]
struct ItemBuilder {
    guid: String,
    title: String,
    link: String,
    enclosure_url: Option<String>,
    enclosure_type: Option<String>,
    pub_date: String,
}

impl ItemBuilder {
    fn finish(self) -> RssFeedItem {
        let title = self.title.trim().to_owned();
        let link = self.link.trim().to_owned();
        let guid = self.guid.trim().to_owned();
        let pub_date = {
            let t = self.pub_date.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_owned())
            }
        };
        let mut built = RssFeedItem {
            guid,
            title,
            link,
            enclosure_url: self.enclosure_url.map(|s| s.trim().to_owned()),
            enclosure_type: self.enclosure_type.map(|s| s.trim().to_owned()),
            pub_date,
        };
        if built.guid.is_empty() {
            built.guid = built.dedup_key();
        }
        built
    }
}

fn find_attr_ci<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn stream_parse_xml_safe(input: &str, parser: &mut RssXmlParser) -> Result<(), AutomationError> {
    let mut rest = input;

    while !rest.is_empty() {
        let Some(lt_idx) = rest.find('<') else {
            let decoded = decode_xml_entities(rest)?;
            if !decoded.is_empty() {
                parser.on_text(&decoded);
            }
            break;
        };

        if lt_idx > 0
            && let Some(text_part) = rest.get(..lt_idx)
        {
            let decoded = decode_xml_entities(text_part)?;
            if !decoded.is_empty() {
                parser.on_text(&decoded);
            }
        }

        let after_lt = rest.get(lt_idx..).unwrap_or("");
        if let Some(after_comment) = after_lt.strip_prefix("<!--") {
            let Some(end_idx) = after_comment.find("-->") else {
                return Err(AutomationError::InvalidFeedXml(
                    "unterminated XML comment".to_owned(),
                ));
            };
            rest = after_comment.get(end_idx.saturating_add(3)..).unwrap_or("");
            continue;
        }
        if let Some(after_cdata) = after_lt.strip_prefix("<![CDATA[") {
            let Some(end_idx) = after_cdata.find("]]>") else {
                return Err(AutomationError::InvalidFeedXml(
                    "unterminated XML CDATA section".to_owned(),
                ));
            };
            if let Some(raw_cdata) = after_cdata.get(..end_idx) {
                parser.on_text(raw_cdata);
            }
            rest = after_cdata.get(end_idx.saturating_add(3)..).unwrap_or("");
            continue;
        }
        if let Some(after_decl) = after_lt.strip_prefix("<!") {
            let prefix_upper = after_decl
                .trim_start()
                .chars()
                .take(12)
                .collect::<String>()
                .to_ascii_uppercase();
            if prefix_upper.starts_with("DOCTYPE")
                || prefix_upper.starts_with("ENTITY")
                || prefix_upper.starts_with("ELEMENT")
                || prefix_upper.starts_with("ATTLIST")
                || prefix_upper.starts_with("NOTATION")
            {
                return Err(AutomationError::UnsafeXmlRejected(format!(
                    "DTD/XXE declaration '<!{prefix_upper}' rejected"
                )));
            }
            return Err(AutomationError::UnsafeXmlRejected(
                "unsupported XML '<!' construct rejected".to_owned(),
            ));
        }
        if let Some(after_pi) = after_lt.strip_prefix("<?") {
            let Some(end_idx) = after_pi.find("?>") else {
                return Err(AutomationError::InvalidFeedXml(
                    "unterminated XML processing instruction".to_owned(),
                ));
            };
            rest = after_pi.get(end_idx.saturating_add(2)..).unwrap_or("");
            continue;
        }

        let tag_body = after_lt.get(1..).unwrap_or("");
        let Some(gt_idx) = find_tag_close_outside_quotes(tag_body) else {
            return Err(AutomationError::InvalidFeedXml(
                "unterminated XML tag".to_owned(),
            ));
        };
        let raw_inside = tag_body.get(..gt_idx).unwrap_or("").trim();
        rest = tag_body.get(gt_idx.saturating_add(1)..).unwrap_or("");
        if raw_inside.is_empty() {
            return Err(AutomationError::InvalidFeedXml("empty XML tag".to_owned()));
        }

        if let Some(end_name_raw) = raw_inside.strip_prefix('/') {
            let name = end_name_raw.trim();
            let local_name = strip_xml_ns(name);
            if local_name.is_empty() {
                return Err(AutomationError::InvalidFeedXml(
                    "empty XML closing tag name".to_owned(),
                ));
            }
            parser.on_end_tag(local_name)?;
            continue;
        }

        let (self_closing, body_no_slash) = match raw_inside.strip_suffix('/') {
            Some(trimmed) => (true, trimmed.trim_end()),
            None => (false, raw_inside),
        };
        let (name_raw, attr_str) = split_xml_tag_name_and_attrs(body_no_slash);
        let local_name = strip_xml_ns(name_raw);
        if local_name.is_empty() {
            return Err(AutomationError::InvalidFeedXml(
                "empty XML opening tag name".to_owned(),
            ));
        }
        let attrs = parse_xml_attributes(attr_str)?;
        parser.on_start_tag(local_name, &attrs, self_closing)?;
    }

    Ok(())
}

fn find_tag_close_outside_quotes(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn strip_xml_ns(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((_, local)) => local,
        None => name,
    }
}

fn split_xml_tag_name_and_attrs(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (s.get(..idx).unwrap_or(""), s.get(idx..).unwrap_or("")),
        None => (s, ""),
    }
}

fn parse_xml_attributes(raw: &str) -> Result<Vec<(String, String)>, AutomationError> {
    let mut attrs = Vec::new();
    let mut cur = raw.trim_start();
    while !cur.is_empty() {
        let Some(eq_idx) = cur.find('=') else {
            break;
        };
        let key = cur.get(..eq_idx).unwrap_or("").trim();
        let after_eq = cur
            .get(eq_idx.saturating_add(1)..)
            .unwrap_or("")
            .trim_start();
        let Some(quote_char) = after_eq.chars().next().filter(|&c| c == '"' || c == '\'') else {
            return Err(AutomationError::InvalidFeedXml(format!(
                "unquoted attribute value for '{key}'"
            )));
        };
        let after_open = after_eq.get(1..).unwrap_or("");
        let Some(end_q) = after_open.find(quote_char) else {
            return Err(AutomationError::InvalidFeedXml(format!(
                "unterminated attribute quote for '{key}'"
            )));
        };
        let val_raw = after_open.get(..end_q).unwrap_or("");
        let val = decode_xml_entities(val_raw)?;
        attrs.push((strip_xml_ns(key).to_owned(), val));
        cur = after_open
            .get(end_q.saturating_add(1)..)
            .unwrap_or("")
            .trim_start();
    }
    Ok(attrs)
}

fn decode_xml_entities(input: &str) -> Result<String, AutomationError> {
    if !input.contains('&') {
        return Ok(input.to_owned());
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(rest.get(..amp_idx).unwrap_or(""));
        let after_amp = rest.get(amp_idx.saturating_add(1)..).unwrap_or("");
        // Bounded 17-byte scan (max 16-byte entity name/ref + `;`) prevents O(n^2) `&`-floods.
        let max_scan = after_amp.len().min(17);
        let mut semi_idx: Option<usize> = None;
        if let Some(window) = after_amp.as_bytes().get(..max_scan) {
            for (idx, &b) in window.iter().enumerate() {
                if b == b';' {
                    semi_idx = Some(idx);
                    break;
                }
                if b == b'&' || b.is_ascii_whitespace() {
                    break;
                }
            }
        }
        let Some(semi_idx) = semi_idx else {
            out.push('&');
            rest = after_amp;
            continue;
        };
        // Entity names/numeric refs cannot span tags or long arbitrary text.
        let entity = after_amp.get(..semi_idx).unwrap_or("");
        if entity.is_empty() || entity.len() > 16 || entity.contains(char::is_whitespace) {
            out.push('&');
            rest = after_amp;
            continue;
        }
        let replacement = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with('#') => Some(decode_numeric_xml_entity(entity)?),
            _ => None,
        };
        match replacement {
            Some(ch) => {
                out.push(ch);
                rest = after_amp.get(semi_idx.saturating_add(1)..).unwrap_or("");
            }
            None => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
                rest = after_amp.get(semi_idx.saturating_add(1)..).unwrap_or("");
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn decode_numeric_xml_entity(entity: &str) -> Result<char, AutomationError> {
    let body = entity.strip_prefix('#').unwrap_or("");
    let code = if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
        u32::from_str_radix(hex, 16)
    } else {
        body.parse::<u32>()
    }
    .map_err(|_| AutomationError::InvalidFeedXml(format!("invalid XML char ref '&{entity};'")))?;
    if code == 0 {
        return Err(AutomationError::UnsafeXmlRejected(
            "numeric NUL character reference rejected".to_owned(),
        ));
    }
    char::from_u32(code).ok_or_else(|| {
        AutomationError::InvalidFeedXml(format!("out-of-range XML char ref '&{entity};'"))
    })
}
