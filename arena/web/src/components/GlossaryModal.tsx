import { useMemo, useState, type CSSProperties } from "react";
import { Badge, Dialog, Kbd } from "@radix-ui/themes";
import { BookOpen, Keyboard, Search, X } from "lucide-react";
import {
  GLOSSARY_LIST,
  KEYBOARD_SHORTCUTS,
  type GlossaryEntry,
} from "../lib/glossary";

export interface GlossaryModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

type CategoryFilter = "all" | GlossaryEntry["category"];

interface CategoryOption {
  value: CategoryFilter;
  label: string;
}

const CATEGORY_OPTIONS: readonly CategoryOption[] = [
  { value: "all", label: "All" },
  { value: "status", label: "Status" },
  { value: "telemetry", label: "Telemetry" },
  { value: "crashes", label: "Crashes" },
  { value: "coverage", label: "Coverage" },
  { value: "corpus", label: "Corpus" },
  { value: "synthesis", label: "Synthesis" },
  { value: "queue", label: "Queue" },
];

const CATEGORY_LABELS: Record<GlossaryEntry["category"], string> = {
  status: "Status",
  telemetry: "Telemetry",
  crashes: "Crashes",
  coverage: "Coverage",
  corpus: "Corpus",
  synthesis: "Synthesis",
  queue: "Queue",
};

const elevatedSurface: CSSProperties = {
  backgroundColor: "var(--bg-elevated)",
  border: "1px solid var(--border-default)",
  color: "var(--text-primary)",
};

export function GlossaryModal({ open, onOpenChange }: GlossaryModalProps) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState<CategoryFilter>("all");

  const filteredEntries = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();

    return GLOSSARY_LIST.filter((entry) => {
      if (category !== "all" && entry.category !== category) {
        return false;
      }

      if (!normalizedQuery) {
        return true;
      }

      return [
        entry.term,
        entry.category,
        entry.summary,
        entry.detail,
      ].some((value) => value.toLowerCase().includes(normalizedQuery));
    });
  }, [category, query]);

  const getPillStyle = (active: boolean): CSSProperties => ({
    ...elevatedSurface,
    backgroundColor: active
      ? "var(--text-primary)"
      : "var(--bg-elevated)",
    color: active
      ? "var(--bg-elevated)"
      : "var(--text-primary)",
    borderColor: active
      ? "var(--text-primary)"
      : "var(--border-default)",
    borderRadius: "6px",
    cursor: "pointer",
    fontFamily: "inherit",
    fontSize: "12px",
    fontWeight: active ? 600 : 500,
    lineHeight: 1,
    padding: "7px 11px",
  });

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Content
        maxWidth="760px"
        style={{
          ...elevatedSurface,
          backdropFilter: "blur(20px)",
          borderRadius: "8px",
          display: "flex",
          flexDirection: "column",
          maxHeight: "88vh",
          overflow: "hidden",
          padding: 0,
          width: "100%",
        }}
      >
        <div
          style={{
            alignItems: "flex-start",
            borderBottom: "1px solid var(--border-default)",
            display: "flex",
            flexShrink: 0,
            gap: "12px",
            justifyContent: "space-between",
            padding: "16px 20px 14px",
          }}
        >
          <div
            style={{
              alignItems: "flex-start",
              display: "flex",
              gap: "10px",
              minWidth: 0,
            }}
          >
            <BookOpen
              aria-hidden="true"
              size={20}
              strokeWidth={1.8}
              style={{ color: "var(--text-primary)", flexShrink: 0, marginTop: 2 }}
            />
            <div>
              <Dialog.Title
                style={{
                  color: "var(--text-primary)",
                  fontSize: "18px",
                  fontWeight: 650,
                  letterSpacing: "-0.01em",
                  lineHeight: 1.25,
                  margin: 0,
                }}
              >
                Glossary &amp; Keyboard Shortcuts
              </Dialog.Title>
              <Dialog.Description
                style={{
                  color: "var(--text-primary)",
                  fontSize: "12px",
                  lineHeight: 1.5,
                  margin: "4px 0 0",
                  opacity: 0.78,
                }}
              >
                Search campaign terms and check the keyboard controls.
              </Dialog.Description>
            </div>
          </div>

          <button
            type="button"
            aria-label="Close glossary"
            onClick={() => onOpenChange(false)}
            style={{
              ...elevatedSurface,
              alignItems: "center",
              borderRadius: "6px",
              cursor: "pointer",
              display: "inline-flex",
              flexShrink: 0,
              height: "30px",
              justifyContent: "center",
              padding: 0,
              width: "30px",
            }}
          >
            <X aria-hidden="true" size={16} strokeWidth={1.8} />
          </button>
        </div>

        <div
          style={{
            color: "var(--text-primary)",
            overflowY: "auto",
            padding: "16px 20px 20px",
          }}
        >
          <div style={{ marginBottom: "12px", position: "relative" }}>
            <Search
              aria-hidden="true"
              size={15}
              strokeWidth={1.8}
              style={{
                color: "var(--text-primary)",
                left: "12px",
                opacity: 0.7,
                pointerEvents: "none",
                position: "absolute",
                top: "11px",
              }}
            />
            <input
              type="search"
              aria-label="Search glossary terms"
              placeholder="Search terms, categories, or descriptions"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              style={{
                ...elevatedSurface,
                borderRadius: "6px",
                boxSizing: "border-box",
                fontFamily: "inherit",
                fontSize: "13px",
                height: "38px",
                outlineOffset: "2px",
                padding: "0 12px 0 36px",
                width: "100%",
              }}
            />
          </div>

          <div
            role="group"
            aria-label="Filter glossary by category"
            style={{
              display: "flex",
              flexWrap: "wrap",
              gap: "6px",
              marginBottom: "20px",
            }}
          >
            {CATEGORY_OPTIONS.map((option) => {
              const active = category === option.value;
              return (
                <button
                  key={option.value}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setCategory(option.value)}
                  style={getPillStyle(active)}
                >
                  {option.label}
                </button>
              );
            })}
          </div>

          <section aria-labelledby="glossary-terms-heading">
            <div
              style={{
                alignItems: "baseline",
                display: "flex",
                justifyContent: "space-between",
                marginBottom: "10px",
              }}
            >
              <h3
                id="glossary-terms-heading"
                style={{
                  color: "var(--text-primary)",
                  fontSize: "14px",
                  fontWeight: 600,
                  margin: 0,
                }}
              >
                Fuzzing Terms and Status Reference
              </h3>
              <span
                style={{
                  color: "var(--text-primary)",
                  fontSize: "11px",
                  fontVariantNumeric: "tabular-nums",
                  opacity: 0.68,
                }}
              >
                {filteredEntries.length} shown
              </span>
            </div>

            {filteredEntries.length > 0 ? (
              <div
                style={{
                  display: "grid",
                  gap: "10px",
                  gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                }}
              >
                {filteredEntries.map((entry) => (
                  <article
                    key={entry.key}
                    style={{
                      ...elevatedSurface,
                      borderRadius: "8px",
                      padding: "12px",
                    }}
                  >
                    <div
                      style={{
                        alignItems: "flex-start",
                        display: "flex",
                        gap: "8px",
                        justifyContent: "space-between",
                        marginBottom: "7px",
                      }}
                    >
                      <h4
                        style={{
                          color: "var(--text-primary)",
                          fontSize: "13px",
                          fontWeight: 600,
                          lineHeight: 1.3,
                          margin: 0,
                        }}
                      >
                        {entry.term}
                      </h4>
                      <Badge
                        variant="soft"
                        style={{
                          ...elevatedSurface,
                          borderRadius: "4px",
                          flexShrink: 0,
                          fontSize: "10px",
                          fontWeight: 500,
                          letterSpacing: 0,
                          lineHeight: "16px",
                          padding: "0 6px",
                        }}
                      >
                        {CATEGORY_LABELS[entry.category]}
                      </Badge>
                    </div>
                    <p
                      style={{
                        color: "var(--text-primary)",
                        fontSize: "12px",
                        fontWeight: 500,
                        lineHeight: 1.45,
                        margin: "0 0 5px",
                      }}
                    >
                      {entry.summary}
                    </p>
                    <p
                      style={{
                        color: "var(--text-primary)",
                        fontSize: "12px",
                        lineHeight: 1.5,
                        margin: 0,
                        opacity: 0.76,
                      }}
                    >
                      {entry.detail}
                    </p>
                  </article>
                ))}
              </div>
            ) : (
              <div
                style={{
                  ...elevatedSurface,
                  borderRadius: "8px",
                  padding: "20px",
                  textAlign: "center",
                }}
              >
                <p
                  style={{
                    color: "var(--text-primary)",
                    fontSize: "13px",
                    margin: "0 0 10px",
                  }}
                >
                  No matching terms.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setQuery("");
                    setCategory("all");
                  }}
                  style={{
                    ...getPillStyle(false),
                    padding: "8px 12px",
                  }}
                >
                  Clear filters
                </button>
              </div>
            )}
          </section>

          <section
            aria-labelledby="keyboard-shortcuts-heading"
            style={{ marginTop: "24px" }}
          >
            <div
              style={{
                alignItems: "center",
                display: "flex",
                gap: "8px",
                marginBottom: "10px",
              }}
            >
              <Keyboard
                aria-hidden="true"
                size={16}
                strokeWidth={1.8}
                style={{ color: "var(--text-primary)" }}
              />
              <h3
                id="keyboard-shortcuts-heading"
                style={{
                  color: "var(--text-primary)",
                  fontSize: "14px",
                  fontWeight: 600,
                  margin: 0,
                }}
              >
                Keyboard Shortcuts
              </h3>
            </div>

            <div
              style={{
                ...elevatedSurface,
                borderRadius: "8px",
                overflow: "hidden",
              }}
            >
              <table
                style={{
                  borderCollapse: "collapse",
                  color: "var(--text-primary)",
                  fontSize: "12px",
                  tableLayout: "fixed",
                  width: "100%",
                }}
              >
                <thead>
                  <tr>
                    <th
                      scope="col"
                      style={{
                        borderBottom: "1px solid var(--border-default)",
                        color: "var(--text-primary)",
                        fontSize: "11px",
                        fontWeight: 600,
                        padding: "8px 12px",
                        textAlign: "left",
                        width: "140px",
                      }}
                    >
                      Key
                    </th>
                    <th
                      scope="col"
                      style={{
                        borderBottom: "1px solid var(--border-default)",
                        color: "var(--text-primary)",
                        fontSize: "11px",
                        fontWeight: 600,
                        padding: "8px 12px",
                        textAlign: "left",
                      }}
                    >
                      Action
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {KEYBOARD_SHORTCUTS.map((shortcut) => (
                    <tr key={shortcut.action}>
                      <td
                        style={{
                          borderBottom:
                            "1px solid var(--border-default)",
                          padding: "7px 12px",
                          verticalAlign: "middle",
                        }}
                      >
                        <Kbd
                          style={{
                            ...elevatedSurface,
                            borderRadius: "4px",
                            display: "inline-block",
                            fontSize: "11px",
                            minWidth: "30px",
                            padding: "2px 7px",
                            textAlign: "center",
                          }}
                        >
                          {shortcut.keys}
                        </Kbd>
                      </td>
                      <td
                        style={{
                          borderBottom:
                            "1px solid var(--border-default)",
                          color: "var(--text-primary)",
                          lineHeight: 1.4,
                          padding: "7px 12px",
                          verticalAlign: "middle",
                        }}
                      >
                        {shortcut.action}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </Dialog.Content>
    </Dialog.Root>
  );
}

export default GlossaryModal;
