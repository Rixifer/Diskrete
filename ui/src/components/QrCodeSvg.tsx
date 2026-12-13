import React, { useMemo } from "react";
import qrcode from "qrcode-generator";

export interface QrCodeSvgProps {
  value: string;
  size?: number;
  label?: string;
}

/**
 * Pure local SVG QR renderer using `qrcode-generator` (MIT).
 * Always renders dark `#050506` modules over a pure `#ffffff` quiet-zone plate
 * for reliable mobile camera scanning across all themes.
 */
export const QrCodeSvg: React.FC<QrCodeSvgProps> = ({
  value,
  size = 200,
  label = "QR Pairing Code",
}) => {
  const matrix = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(value);
    qr.make();
    const count = qr.getModuleCount();
    const cells: string[] = [];
    for (let r = 0; r < count; r += 1) {
      for (let c = 0; c < count; c += 1) {
        if (qr.isDark(r, c)) {
          cells.push(`M${c},${r}h1v1h-1z`);
        }
      }
    }
    return { count, pathData: cells.join("") };
  }, [value]);

  const quietZone = 3;
  const viewSize = matrix.count + quietZone * 2;

  return (
    <svg
      role="img"
      aria-label={label}
      data-testid="qr-code-svg"
      width={size}
      height={size}
      viewBox={`-${quietZone} -${quietZone} ${viewSize} ${viewSize}`}
      shapeRendering="crispEdges"
      className="qr-svg-frame"
    >
      <rect
        x={-quietZone}
        y={-quietZone}
        width={viewSize}
        height={viewSize}
        fill="#ffffff"
      />
      <path d={matrix.pathData} fill="#050506" />
    </svg>
  );
};
