import React, { useEffect, useRef, useMemo, useState } from "react";

export interface PaletteAction {
  id: string;
  label: string;
  section: string;
  hint?: string;
  shortcut?: string;
  onRun: () => void;
}

export interface CommandPaletteProps {
  actions: PaletteAction[];
  open: boolean;
  onClose: () => void;
}

function matchesQuery(action: PaletteAction, query: string): boolean {
  if (!query) {
    return true;
  }
  const needle = query.toLowerCase();
  const haystacks = [action.label, action.section, action.hint].filter(
    (value): value is string => Boolean(value),
  );
  return haystacks.some((value) => value.toLowerCase().includes(needle));
}

export function CommandPalette({
  actions,
  open,
  onClose,
}: CommandPaletteProps): React.ReactElement | null {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);

  const filtered = useMemo(
    () => actions.filter((action) => matchesQuery(action, query)),
    [actions, query],
  );

  const grouped = useMemo(() => {
    const map = new Map<string, PaletteAction[]>();
    for (const action of filtered) {
      const list = map.get(action.section);
      if (list) {
        list.push(action);
      } else {
        map.set(action.section, [action]);
      }
    }
    return map;
  }, [filtered]);

  const sectionCounts = useMemo(() => {
    let total = 0;
    grouped.forEach((list) => {
      total += list.length;
    });
    return total;
  }, [grouped]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIndex(0);
      const handle = requestAnimationFrame(() => {
        inputRef.current?.focus();
      });
      return () => cancelAnimationFrame(handle);
    }
    return undefined;
  }, [open]);

  useEffect(() => {
    if (activeIndex >= filtered.length) {
      setActiveIndex(Math.max(0, filtered.length - 1));
    }
  }, [filtered.length, activeIndex]);

  useEffect(() => {
    if (!open) {
      return undefined;
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === "ArrowDown") {
        event.preventDefault();
        if (filtered.length === 0) {
          return;
        }
        setActiveIndex((current) => (current + 1) % filtered.length);
        return;
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        if (filtered.length === 0) {
          return;
        }
        setActiveIndex(
          (current) => (current - 1 + filtered.length) % filtered.length,
        );
        return;
      }
      if (event.key === "Enter") {
        event.preventDefault();
        const selected = filtered[activeIndex];
        if (selected) {
          selected.onRun();
          onClose();
        }
        return;
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [open, filtered, activeIndex, onClose]);

  useEffect(() => {
    const element = listRef.current;
    const active = element?.querySelector<HTMLLIElement>(
      '[data-active="true"]',
    );
    if (active) {
      active.scrollIntoView({ block: "nearest" });
    }
  }, [activeIndex]);

  if (!open) {
    return null;
  }

  const handleBackdropClick = (event: React.MouseEvent) => {
    if (event.target === event.currentTarget) {
      onClose();
    }
  };

  const handleModalClick = (event: React.MouseEvent) => {
    event.stopPropagation();
  };

  const renderBody = () => {
    if (sectionCounts === 0) {
      return (
        <li className="palette-empty">
          No matching commands were found for{" "}
          <span className="palette-empty-query">{query}</span>.
        </li>
      );
    }

    const groups = [...grouped.entries()];
    return groups.map(([section, list]) => (
      <React.Fragment key={section}>
        <li className="palette-section" aria-hidden="true">
          {section}
        </li>
        {list.map((action, offset) => {
          const index = actions.indexOf(action);
          const isActive =
            filtered.length > 0 && index === activeIndex;
          return (
            <li
              key={action.id}
              data-active={isActive}
              className={
                "palette-item" + (isActive ? " palette-item-active" : "")
              }
              onMouseEnter={() => setActiveIndex(index)}
              onClick={() => {
                action.onRun();
                onClose();
              }}
            >
              <span className="palette-item-label">{action.label}</span>
              {action.shortcut ? (
                <span className="palette-item-shortcut">
                  {action.shortcut.split("+").map((segment, segmentIndex) => (
                    <React.Fragment key={segment}>
                      {segmentIndex > 0 && <span className="palette-sep">+</span>}
                      <kbd>{segment}</kbd>
                    </React.Fragment>
                  ))}
                </span>
              ) : null}
            </li>
          );
        })}
      </React.Fragment>
    ));
  };

  return (
    <div
      className="arena-glass backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onMouseDown={handleBackdropClick}
    >
      <div
        className="arena-glass modal rounded-[14px]"
        onMouseDown={handleModalClick}
      >
        <div className="palette-header">
          <svg
            className="palette-icon"
            width="18"
            height="18"
            viewBox="0 0 24 24"
            aria-hidden="true"
          >
            <path
              fill="currentColor"
              d="M15.5 2.5a1.5 1.5 0 0 1 0 3h-3a1.5 1.5 0 0 1 0-3h3ZM4 5a1 1 0 0 0 0 2h10a1 1 0 1 0 0-2H4Zm1 5a1 1 0 1 0 0 2h7a1 1 0 1 0 0-2H5Zm-1 5a1 1 0 1 0 0 2h12a1 1 0 1 0 0-2H5Z"
            />
          </svg>
          <input
            ref={inputRef}
            className="palette-input"
            type="text"
            value={query}
            placeholder="Type a command or search…"
            onChange={(event) => {
              setQuery(event.target.value);
              setActiveIndex(0);
            }}
          />
        </div>
        <ul ref={listRef} className="palette-list">
          {renderBody()}
        </ul>
      </div>
    </div>
  );
}