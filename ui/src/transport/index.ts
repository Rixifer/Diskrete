import type { ControlTransport } from "./ControlTransport";
import { DesktopBridgeControlTransport } from "./DesktopBridgeTransport";
import { HttpControlTransport, type HttpTransportOptions } from "./HttpControlTransport";

export * from "./baseUrl";
export * from "./ControlTransport";
export * from "./DesktopBridgeTransport";
export * from "./HttpControlTransport";

export function createDefaultTransport(options?: HttpTransportOptions): ControlTransport {
  if (typeof window !== "undefined" && window.__BT_DESKTOP_BRIDGE__) {
    return new DesktopBridgeControlTransport(window.__BT_DESKTOP_BRIDGE__);
  }
  return new HttpControlTransport(options);
}
