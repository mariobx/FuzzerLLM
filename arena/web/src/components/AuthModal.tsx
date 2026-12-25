import React, { useEffect, useRef, useState } from "react";

const styles: Record<string, React.CSSProperties> = {
  overlay: {
    position: "fixed",
    inset: 0,
    backgroundColor: "rgba(12, 4, 7, 0.72)",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    zIndex: 2147483647,
    fontFamily:
      "'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace",
  },
  modal: {
    width: "min(92vw, 460px)",
    background: "linear-gradient(160deg, #1a070a 0%, #0d0305 100%)",
    border: "1px solid #7a1220",
    borderRadius: "10px",
    boxShadow: "0 18px 60px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(220,30,50,0.15)",
    padding: "26px 26px 22px",
    boxSizing: "border-box",
  },
  title: {
    color: "#ff4d6d",
    fontSize: "15px",
    fontWeight: 700,
    letterSpacing: "0.14em",
    margin: 0,
    marginBottom: "6px",
    textTransform: "uppercase",
  },
  subtitle: {
    color: "#b98c96",
    fontSize: "12px",
    lineHeight: 1.5,
    margin: "0 0 18px",
  },
  error: {
    color: "#ff8096",
    backgroundColor: "rgba(220, 30, 50, 0.12)",
    border: "1px solid rgba(220, 30, 50, 0.4)",
    borderRadius: "6px",
    padding: "9px 12px",
    fontSize: "12px",
    lineHeight: 1.45,
    marginBottom: "16px",
    wordBreak: "break-word",
  },
  label: {
    display: "block",
    color: "#d9a3ad",
    fontSize: "11px",
    letterSpacing: "0.1em",
    textTransform: "uppercase",
    marginBottom: "8px",
  },
  input: {
    width: "100%",
    boxSizing: "border-box",
    background: "#0a0204",
    border: "1px solid #6b1522",
    borderRadius: "6px",
    color: "#ffe3e9",
    fontFamily: "inherit",
    fontSize: "14px",
    padding: "11px 12px",
    outline: "none",
    transition: "border-color 0.15s ease, box-shadow 0.15s ease",
  },
  hint: {
    color: "#9c6b77",
    fontSize: "11px",
    lineHeight: 1.55,
    marginTop: "10px",
    marginBottom: "20px",
  },
  code: {
    fontFamily: "inherit",
    color: "#ff93a6",
    background: "rgba(220, 30, 50, 0.14)",
    padding: "1px 5px",
    borderRadius: "4px",
  },
  submit: {
    width: "100%",
    background: "linear-gradient(180deg, #dc1e32 0%, #a30f20 100%)",
    border: "1px solid #dc1e32",
    borderRadius: "6px",
    color: "#ffffff",
    fontFamily: "inherit",
    fontSize: "13px",
    fontWeight: 700,
    letterSpacing: "0.12em",
    padding: "12px 16px",
    cursor: "pointer",
    textTransform: "uppercase",
    transition: "background 0.15s ease, transform 0.1s ease",
  },
};

export interface AuthModalProps {
  open: boolean;
  error?: string | null;
  onSubmit: (token: string) => void;
}

const AuthModal: React.FC<AuthModalProps> = ({ open, error, onSubmit }) => {
  const [token, setToken] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setToken("");
      const t = setTimeout(() => inputRef.current?.focus(), 30);
      return () => clearTimeout(t);
    }
  }, [open]);

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    onSubmit(token.trim());
  };

  if (!open) {
    return null;
  }

  return (
    <div style={styles.overlay} onMouseDown={() => {}}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Arena authentication required"
        style={styles.modal}
      >
        <h2 style={styles.title}>Authentication Required</h2>
        <p style={styles.subtitle}>
          The Arena server rejected this session. Provide an Arena auth token to
          re-establish access.
        </p>

        {error ? (
          <div style={styles.error} role="alert">
            {error}
          </div>
        ) : null}

        <form onSubmit={handleSubmit}>
          <label style={styles.label} htmlFor="arena-token">
            ARENA AUTH TOKEN
          </label>
          <input
            ref={inputRef}
            id="arena-token"
            type="password"
            inputMode="text"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={token}
            placeholder="Paste arena auth token here"
            style={styles.input}
            onFocus={(e) => {
              e.currentTarget.style.borderColor = "#dc1e32";
              e.currentTarget.style.boxShadow =
                "0 0 0 2px rgba(220, 30, 50, 0.3)";
            }}
            onBlur={(e) => {
              e.currentTarget.style.borderColor = "#6b1522";
              e.currentTarget.style.boxShadow = "none";
            }}
            onChange={(e) => setToken(e.target.value)}
          />

          <p style={styles.hint}>
            If the Arena server was bound to a non-loopback address, the auth
            token was printed exactly once to{" "}
            <code style={styles.code}>fuzzerllm-arena</code> stderr. Copy it
            from that output and paste it above.
          </p>

          <button
            type="submit"
            style={styles.submit}
            onMouseEnter={(e) => {
              e.currentTarget.style.background =
                "linear-gradient(180deg, #ef2a3e 0%, #b81325 100%)";
            }}
            onMouseLeave={(e) => {
              e.currentTarget.style.background =
                "linear-gradient(180deg, #dc1e32 0%, #a30f20 100%)";
            }}
            onMouseDown={(e) => {
              e.currentTarget.style.transform = "translateY(1px)";
            }}
            onMouseUp={(e) => {
              e.currentTarget.style.transform = "translateY(0)";
            }}
          >
            UNLOCK ARENA
          </button>
        </form>
      </div>
    </div>
  );
};

export default AuthModal;
