import { useEffect, useState, type ReactElement } from 'react';
import { formatNumber } from '../lib/formatters';

type Schedule = 'explore' | 'fast' | 'coe' | 'rare';

interface SeedEnergy {
  seed_id: string;
  energy: number;
  share_pct: number;
}

interface EnergyResponse {
  seeds?: SeedEnergy[];
}

const SCHEDULES: { key: Schedule; label: string }[] = [
  { key: 'explore', label: 'Explore' },
  { key: 'fast', label: 'Fast' },
  { key: 'coe', label: 'Coe' },
  { key: 'rare', label: 'Rare' },
];

export function PowerScheduleBar({ targetId }: { targetId: string | null }): ReactElement {
  const [schedule, setSchedule] = useState<Schedule>('explore');
  const [seeds, setSeeds] = useState<SeedEnergy[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!targetId) {
      setSeeds([]);
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    const url = `/api/v1/corpus/${encodeURIComponent(targetId)}/power-schedule?schedule=${schedule}`;
    fetch(url, { signal: controller.signal })
      .then((r) => (r.ok ? (r.json() as Promise<EnergyResponse>) : Promise.resolve({} as EnergyResponse)))
      .then((data) => {
        setSeeds(Array.isArray(data.seeds) ? data.seeds : []);
        setLoading(false);
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setSeeds([]);
          setLoading(false);
        }
      });
    return () => controller.abort();
  }, [targetId, schedule]);

  const top = [...seeds].sort((a, b) => b.energy - a.energy).slice(0, 5);
  const disabled = !targetId;

  return (
    <div
      style={{
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-subtle)',
        borderRadius: 8,
        padding: 12,
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
      }}
    >
      <div className="arena-segment-group" style={{ display: 'flex', gap: 4, opacity: disabled ? 0.5 : 1 }}>
        {SCHEDULES.map((s) => (
          <button
            key={s.key}
            type="button"
            disabled={disabled}
            onClick={() => setSchedule(s.key)}
            className={`arena-segment-pill${schedule === s.key ? ' arena-segment-pill-active' : ''}`}
            style={{
              flex: 1,
              padding: '6px 8px',
              borderRadius: 6,
              cursor: disabled ? 'not-allowed' : 'pointer',
              border: '1px solid var(--border-subtle)',
              background: schedule === s.key ? 'var(--accent-primary-subtle)' : 'transparent',
              color: schedule === s.key ? 'var(--accent-primary)' : 'var(--text-secondary)',
              fontSize: 12,
              fontWeight: 600,
            }}
          >
            {s.label}
          </button>
        ))}
      </div>

      {disabled ? (
        <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>Select a target to view seed energy.</div>
      ) : loading ? (
        <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>Loading seed energy...</div>
      ) : top.length === 0 ? (
        <div style={{ color: 'var(--text-muted)', fontSize: 12 }}>No ranked seeds for this schedule.</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {top.map((s) => {
            const pct = Math.min(100, Math.max(0, s.share_pct));
            return (
              <div key={s.seed_id} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12 }}>
                  <span style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{s.seed_id}</span>
                  <span style={{ display: 'flex', gap: 8, color: 'var(--text-secondary)' }}>
                    <span>{formatNumber(s.energy)}</span>
                    <span style={{ color: 'var(--text-muted)' }}>{s.share_pct.toFixed(1)}%</span>
                  </span>
                </div>
                <div
                  style={{
                    height: 6,
                    borderRadius: 3,
                    background: 'var(--border-subtle)',
                    overflow: 'hidden',
                  }}
                >
                  <div
                    style={{
                      width: `${pct}%`,
                      height: '100%',
                      background: 'var(--accent-primary)',
                      transition: 'width 0.2s ease',
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}