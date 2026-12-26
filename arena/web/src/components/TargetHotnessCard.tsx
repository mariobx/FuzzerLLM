import React from "react";

export interface HotnessItem {
  target_id: string;
  name?: string;
  distance: number;
  budget_share: number;
  crashes: number;
}

export interface TargetHotnessCardProps {
  items: HotnessItem[];
  onSelectTarget?: (targetId: string) => void;
}

export function TargetHotnessCard({ items, onSelectTarget }: TargetHotnessCardProps): React.ReactElement {
  const sortedItems = [...items].sort((a, b) => b.budget_share - a.budget_share);

  return (
    <div className="arena-glass rounded-[12px] p-3 space-y-2">
      <h3 className="font-semibold text-text-primary mb-2 flex items-center gap-2">
        Directed Target Focus (Thompson Bandit)
      </h3>

      {sortedItems.length === 0 ? (
        <p className="text-text-muted text-sm">No targets ranked yet.</p>
      ) : (
        sortedItems.map((item) => (
          <div
            key={item.target_id}
            className="flex items-center justify-between p-2 rounded-lg bg-white/10 hover:bg-white/15 transition cursor-pointer"
            onClick={() => onSelectTarget?.(item.target_id)}
          >
            <button className="text-left flex items-center gap-3 w-full">
              <span
                className={`text-text-primary font-medium truncate max-w-[200px]`}
                title={item.name}
              >
                {item.name || item.target_id}
              </span>
            </button>

            <div className="flex items-center gap-3">
              <span
                className={`text-text-secondary text-sm ${
                  Number.isFinite(item.distance)
                    ? ""
                    : "font-semibold text-accent-primary"
                }`}
              >
                {Number.isFinite(item.distance) ? item.distance.toFixed(2) : "inf"}
              </span>

              <div
                className="w-20 h-2 bg-white/10 rounded-full overflow-hidden flex items-end"
                aria-label={`Budget share ${Math.round(Math.max(0, Math.min(1, item.budget_share)) * 100)} percent`}
              >
                <div
                  style={{ height: `${Math.round(Math.max(0, Math.min(1, item.budget_share)) * 100)}%` }}
                  className="w-full bg-accent-primary rounded-full"
                />
              </div>

              {item.crashes > 0 && (
                <span
                  className={`text-text-muted text-xs px-2 py-0.5 rounded-full bg-white/5 ${
                    item.crashes > 0 ? "text-red-400" : ""
                  }`}
                >
                  crashes {item.crashes}
                </span>
              )}
            </div>
          </div>
        ))
      )}
    </div>
  );
}