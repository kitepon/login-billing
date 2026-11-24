import qrcode from "qrcode-generator";

const QUIET = 4;

/** The QR of `text` at error correction level L with a quiet zone of 4 modules, as an SVG string that has a viewBox and no size: the product sizes it (700 px or larger for a token this long). */
export function qrSvg(text: string): string {
  const q = qrcode(0, "L");
  q.addData(text);
  q.make();
  const n = q.getModuleCount(), size = n + 2 * QUIET;
  let d = "";
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (!q.isDark(r, c)) continue;
      let end = c + 1;
      while (end < n && q.isDark(r, end)) end++;
      d += `M${c + QUIET} ${r + QUIET}h${end - c}v1h-${end - c}z`;
      c = end;
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges"><rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
