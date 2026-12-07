/**
 * Outpost Gate: seven inspection gates inside an isometric perimeter bay.
 * The gate under the pointer rises upright and highlights while neighboring
 * gates part along the channel, staggered outward on the 700ms lift curve.
 */
const {
  Cam, clamp, facing, fillet, fit, hull, open, poly, proj, rad, ringAt, rrect, run, seg,
  tdone, tset, tval, tween, disposer, mk, place, pointer, reflect, register,
} = HL;

const N = 7, W = 86, H = 52, G = 14, TW = 24, TH = 7, TABS = [7, 31, 55], TK = 1.6;
const REST = -12, BACK = -22, FWD = 18, LIFT = 15;
const X0 = -6, X1 = W + 6, Y0 = -10, Y1 = (N - 1) * G + 10, WH = 19, WR = 6, WT = 2.4;

const LR = (pts) => (pts[0][0] <= pts[pts.length - 1][0] ? pts : pts.slice().reverse());

function bay(P, front, outer, inner) {
  const far = [
    [poly(hull(ringAt(P, outer, 0).concat(ringAt(P, outer, WH)))), "sil"],
    [poly(ringAt(P, inner, WH)), "nf"],
    [open(ringAt(P, run(inner, (q) => !front(q)), 2.5)), "nf lo"],
  ];
  const iF = LR(ringAt(P, run(inner, front), WH));
  const oT = LR(ringAt(P, run(outer, front), WH));
  const oB = LR(ringAt(P, run(outer, front), 0));
  const hx = (X0 + X1) / 2;
  const onFront = (ring) => ring.map((q) => P(q.u, Y1, q.v));
  const near = [
    [poly([...iF, oT[oT.length - 1], ...oB.slice().reverse(), oT[0]]), "fo"],
    [open(oT), "nf lo"],
    [open(iF), "nf"],
    [open([oT[0], ...oB, oT[oT.length - 1]]), "nf sil"],
    [poly(onFront(rrect(hx - 12, 6, hx + 12, 12.5, 3, 5))), "nf"],
    [poly(onFront(rrect(hx - 10, 7.8, hx + 10, 10.8, 1.5, 5))), "nf lo"],
  ];
  return { far, near };
}

function gate(i) {
  const n = N - i;
  const t0 = TABS[(N - 1 - i) % 3];
  const shape = fillet(
    [[0, 0], [W, 0], [W, H], [t0 + TW, H], [t0 + TW, H + TH], [t0, H + TH], [t0, H], [0, H]],
    [1.2, 1.2, 3.2, 1.8, 2.4, 2.4, 1.8, 3.2],
  );
  return { n, t0, shape };
}

function pose(P, i, t0, shape, th, lift) {
  const yb = i * G, s = Math.sin(rad(th)), c = Math.cos(rad(th));
  const w = (u, v) => P(u, yb + v * s, v * c + lift);
  const wb = (u, v) => P(u, yb + v * s - TK * c, v * c + TK * s + lift);
  const dots = [];
  for (let k = 0; k < N; k++) {
    dots.push(w(t0 + TW / 2 + (k - (N - 1) / 2) * 2.9, H + TH / 2));
  }
  return {
    back: poly(shape.map((p) => wb(p[0], p[1]))),
    face: poly(shape.map((p) => w(p[0], p[1]))),
    seal: seg(w(7, H - 10), w(W - 7, H - 10)),
    rails: [H - 18, H - 26, H - 34].map((v) => seg(w(7, v), w(W - 7, v))).join(""),
    dots,
  };
}

function mount({ stage, svg, read }, value) {
  const bag = disposer();
  let stag = value;

  const C = Cam(45, 0.5, 1.66);
  fit(C, [[X0, Y0, 0], [X1, Y1, -8], [X1, Y0, 0], [X0, Y1, 0], [X0, Y0, H + TH], [X1, Y0, H + TH + LIFT]], 200, 166);
  const P = proj(C), front = facing(C);
  const outer = rrect(X0, Y0, X1, Y1, WR, 6);
  const inner = rrect(X0 + WT, Y0 + WT, X1 - WT, Y1 - WT, WR - WT, 6);
  const paths = bay(P, front, outer, inner);

  const g = mk("g", {}, svg);
  reflect(svg, g, P, front, outer, 0, 14);
  for (const [d, cls] of paths.far) mk("path", { d, class: cls }, g);

  const gates = [];
  for (let i = 0; i < N; i++) {
    const { n, t0, shape } = gate(i);
    const grp = mk("g", {}, g);
    const back = mk("path", { class: "lo" }, grp);
    const face = mk("path", { class: "sil" }, grp);
    const seal = mk("path", { class: "nf" }, grp);
    const rails = mk("path", { class: "nf lo" }, grp);
    const dots = [];
    for (let k = 0; k < N; k++) {
      const cls = k === n - 1 ? (i === N - 1 ? "dot" : "dot m") : "dot off";
      dots.push(mk("circle", { r: 1.05, class: cls }, grp));
    }
    gates.push({ n, t0, shape, back, face, seal, rails, dots, a: tween(REST), z: tween(0) });
  }

  for (const [d, cls] of paths.near) mk("path", { d, class: cls }, g);

  const top = (i) => P(W / 2, i * G + H * Math.sin(rad(REST)), H * Math.cos(rad(REST)));
  const c0 = top(0), c1 = top(1), d = [c1[0] - c0[0], c1[1] - c0[1]];
  const px0 = P(0, 0, 0), px1 = P(1, 0, 0), ex = [px1[0] - px0[0], px1[1] - px0[1]];
  const HALF = W / 2 + 6, det = d[0] * ex[1] - d[1] * ex[0];

  function hit([x, y]) {
    const qx = x - c0[0], qy = y - c0[1];
    const s = (qx * ex[1] - qy * ex[0]) / det, r = (d[0] * qy - d[1] * qx) / det;
    if (Math.abs(r) > HALF || s < -0.5 || s > N + 0.5) return -1;
    return clamp(Math.round(s), 0, N - 1);
  }

  function draw(i, th, lift) {
    const gt = gates[i], q = pose(P, i, gt.t0, gt.shape, th, lift);
    gt.back.setAttribute("d", q.back);
    gt.face.setAttribute("d", q.face);
    gt.seal.setAttribute("d", q.seal);
    gt.rails.setAttribute("d", q.rails);
    gt.dots.forEach((el, k) => place(el, q.dots[k]));
  }

  const B = register(stage, (_dt, now) => {
    let moving = false;
    gates.forEach((gt, i) => {
      draw(i, tval(gt.a, now), tval(gt.z, now));
      if (!tdone(gt.a, now) || !tdone(gt.z, now)) moving = true;
    });
    return moving;
  });
  bag.add(B.unregister);

  let act = -1;
  const caption = (a) => (a < 0 ? "rest" : String(N - a).padStart(2, "0"));

  function setActive(a) {
    if (a === act) return;
    const now = performance.now(), from = a >= 0 ? a : act;
    act = a;
    gates.forEach((gt, i) => {
      const delay = Math.abs(i - from) * stag;
      const th = a < 0 ? REST : i < a ? BACK : i > a ? FWD : 0;
      tset(gt.a, th, now, delay);
      tset(gt.z, a === i ? LIFT : 0, now, delay);
      gt.face.classList.toggle("hi", i === a);
      gt.seal.classList.toggle("hi", i === a);
      const isRestMark = a < 0 && i === N - 1;
      gt.dots[gt.n - 1].setAttribute("class", i === a || isRestMark ? "dot" : "dot m");
    });
    read.textContent = caption(a);
    B.wake();
  }

  setActive(-1);
  gates.forEach((_, i) => draw(i, REST, 0));
  read.textContent = "rest";

  bag.add(pointer(stage, { move: (p) => setActive(hit(p)), leave: () => setActive(-1) }));
  bag.add(() => svg.replaceChildren());

  return {
    set: (v) => { stag = v; },
    destroy: bag.dispose,
  };
}

hairline({
  name: "outpost-gate",
  means: "Seven firewall stages in a perimeter bay; the active gate lifts upright while neighbors part.",
  rules: [1, 2, 8, 10],
  range: [0, 40, 85],
  tour: [[155, 165], [200, 128], [268, 122], null],
  mount,
});
