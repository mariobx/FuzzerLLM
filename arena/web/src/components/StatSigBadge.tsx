import { useEffect, useState, type ReactElement } from "react";
import { sanitizeZero } from "../lib/formatters";

function erfc(x: number): number {
  const z = Math.abs(x);
  const t = 1 / (1 + 0.5 * z);
  const r =
    t *
    Math.exp(
      -z * z -
        1.26551223 +
        t *
          (1.00002368 +
            t *
              (0.37409196 +
                t *
                  (0.09678418 +
                    t *
                      (-0.18628806 +
                        t *
                          (0.27886807 +
                            t *
                              (-1.13520398 +
                                t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))),
    );
  return x >= 0 ? r : 2 - r;
}

function midranks(data: readonly number[]): number[] {
  const indexed = data.map((v, i) => ({ v, i }));
  indexed.sort((a, b) => a.v - b.v);
  const ranks = new Array<number>(data.length);
  let pos = 0;
  while (pos < indexed.length) {
    let end = pos;
    while (end < indexed.length && indexed[end].v === indexed[pos].v) end++;
    const avg = (pos + 1 + end) / 2;
    for (let k = pos; k < end; k++) ranks[indexed[k].i] = avg;
    pos = end;
  }
  return ranks;
}

export function varghaDelaneyA12(a: readonly number[], b: readonly number[]): number {
  const fa = a.filter(Number.isFinite);
  const fb = b.filter(Number.isFinite);
  if (fa.length === 0 || fb.length === 0) return 0.5;
  let count = 0;
  for (const av of fa) {
    for (const bv of fb) {
      if (av > bv) count++;
      else if (av === bv) count += 0.5;
    }
  }
  return count / (fa.length * fb.length);
}

export function effectMagnitude(a12: number): "negligible" | "small" | "medium" | "large" {
  const d = Math.abs(a12 - 0.5);
  if (d >= 0.21) return "large";
  if (d >= 0.14) return "medium";
  if (d >= 0.06) return "small";
  return "negligible";
}

export interface MannWhitneyResult {
  pValue: number;
  a12: number;
  magnitude: "negligible" | "small" | "medium" | "large";
  significant: boolean;
}

export function mannWhitneyU(a: readonly number[], b: readonly number[]): MannWhitneyResult {
  const fa = a.filter(Number.isFinite);
  const fb = b.filter(Number.isFinite);
  const n1 = fa.length;
  const n2 = fb.length;
  const a12 = varghaDelaneyA12(fa, fb);
  const magnitude = effectMagnitude(a12);
  if (n1 === 0 || n2 === 0) return { pValue: 1, a12, magnitude, significant: false };

  const combined = [...fa, ...fb];
  const ranks = midranks(combined);
  const r1 = ranks.slice(0, n1).reduce((s, r) => s + r, 0);
  const uStat = r1 - (n1 * (n1 + 1)) / 2;

  const tieGroups = new Map<number, number>();
  for (const v of combined) tieGroups.set(v, (tieGroups.get(v) ?? 0) + 1);
  let tieCorrection = 0;
  for (const t of tieGroups.values()) {
    if (t > 1) tieCorrection += t * t * t - t;
  }

  const mu = (n1 * n2) / 2;
  const sigma = Math.sqrt(
    ((n1 * n2) / 12) * (n1 + n2 + 1 - tieCorrection / ((n1 + n2) * (n1 + n2 - 1))),
  );
  if (sigma === 0) return { pValue: 1, a12, magnitude, significant: false };

  const z = (uStat - mu) / sigma;
  const pValue = erfc(Math.abs(z) / Math.SQRT2);
  return { pValue: sanitizeZero(pValue), a12, magnitude, significant: pValue < 0.05 };
}

interface BackendSig {
  p_value?: number;
  pValue?: number;
  a12?: number;
  magnitude?: MannWhitneyResult["magnitude"];
  significant?: boolean;
}

export function StatSigBadge({
  sampleA,
  sampleB,
  label,
}: {
  sampleA: readonly number[];
  sampleB: readonly number[];
  label?: string;
}): ReactElement {
  const [remote, setRemote] = useState<MannWhitneyResult | null>(null);
  const key = JSON.stringify({ a: sampleA, b: sampleB, label });

  useEffect(() => {
    if (sampleA.length === 0 || sampleB.length === 0) {
      setRemote(null);
      return;
    }
    const ctrl = new AbortController();
    setRemote(null);
    fetch("/api/v1/compare/significance", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sample_a: sampleA, sample_b: sampleB }),
      signal: ctrl.signal,
    })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error("bad status"))))
      .then((d: BackendSig) => {
        const pValue = d.p_value ?? d.pValue;
        if (typeof pValue !== "number" || !Number.isFinite(pValue)) {
          throw new Error("bad payload");
        }
        const a12 = typeof d.a12 === "number" ? d.a12 : varghaDelaneyA12(sampleA, sampleB);
        setRemote({
          pValue: sanitizeZero(pValue),
          a12,
          magnitude: d.magnitude ?? effectMagnitude(a12),
          significant: typeof d.significant === "boolean" ? d.significant : pValue < 0.05,
        });
      })
      .catch(() => {
        if (!ctrl.signal.aborted) setRemote(null);
      });
    return () => ctrl.abort();
  }, [key, sampleA, sampleB, label]);

  const result = remote ?? mannWhitneyU(sampleA, sampleB);
  const colorVar = result.significant ? "var(--status-ok)" : "var(--text-muted)";

  return (
    <span
      className="arena-glass-pill font-mono-num"
      style={{
        border: `1px solid ${colorVar}`,
        color: colorVar,
        background: "var(--bg-surface)",
        padding: "2px 8px",
        borderRadius: "9999px",
        fontSize: "0.75rem",
        display: "inline-flex",
        gap: "6px",
        alignItems: "center",
      }}
    >
      {label && <span style={{ color: "var(--text-secondary)" }}>{label}</span>}
      <span>p={result.pValue.toFixed(4)}</span>
      <span style={{ color: "var(--border-subtle)" }}>|</span>
      <span>
        A12={result.a12.toFixed(3)} ({result.magnitude})
      </span>
    </span>
  );
}