// Shared geometry of the diagrams (Pipeline, Architecture, FlowPath, LockVerify). Stops are rings
// of one size (Pin.astro), and within a drawing every arrow has the same length, weight and head,
// with the same clear space at both ends.
export const R = 23;      // a ring's radius
export const CLEAR = 10;  // between a ring (or a panel) and the end of an arrow
const ARM = 5;            // how far back the head reaches

const f = (v) => Math.round(v * 10) / 10;

// an open head at (x, y), pointing along the unit vector (ux, uy)
const head = (x, y, ux, uy) => {
  const bx = x - ARM * ux, by = y - ARM * uy, wx = -uy * ARM * 0.85, wy = ux * ARM * 0.85;
  return `M${f(bx + wx)},${f(by + wy)}L${f(x)},${f(y)}L${f(bx - wx)},${f(by - wy)}`;
};
const unit = (dx, dy) => { const m = Math.hypot(dx, dy) || 1; return [dx / m, dy / m]; };

/** A straight arrow: its line runs all the way into the head. `both` puts a head on each end. */
export function arrow(x1, y1, x2, y2, both = false) {
  const [ux, uy] = unit(x2 - x1, y2 - y1);
  return `M${f(x1)},${f(y1)}L${f(x2)},${f(y2)}${head(x2, y2, ux, uy)}${both ? head(x1, y1, -ux, -uy) : ""}`;
}
/** The arrow between two rings on one row or column, `CLEAR` away from each. */
export function hop(a, b, both = false) {
  const [ux, uy] = unit(b.x - a.x, b.y - a.y), d = R + CLEAR;
  return arrow(a.x + ux * d, a.y + uy * d, b.x - ux * d, b.y - uy * d, both);
}
/** A curved arrow (cubic), and the bare curve for something that travels along it. */
export const curve = (x1, y1, ax, ay, bx, by, x2, y2) => `M${f(x1)},${f(y1)}C${f(ax)},${f(ay)} ${f(bx)},${f(by)} ${f(x2)},${f(y2)}`;
export function curved(x1, y1, ax, ay, bx, by, x2, y2) {
  const [ux, uy] = unit(x2 - bx, y2 - by);
  return curve(x1, y1, ax, ay, bx, by, x2, y2) + head(x2, y2, ux, uy);
}
