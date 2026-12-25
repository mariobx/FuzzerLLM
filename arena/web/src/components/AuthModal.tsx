import React, { useEffect, useRef, useState } from "react";
import { Dialog, TextField, Button, Text } from "@radix-ui/themes";
import { KeyRound } from "lucide-react";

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

  const handleTokenChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    setToken(event.target.value);
  };

  return (
    <Dialog.Root open={open}>
      <Dialog.Content
        style={{
          width: "min(92vw, 460px)",
          backgroundColor: "var(--bg-elevated)",
          border: "1px solid var(--border-default)",
          borderRadius: "8px",
          padding: "16px",
        }}
      >
        <Dialog.Title
          style={{
            color: "var(--text-primary)",
            fontSize: "15px",
            fontWeight: 700,
            letterSpacing: "0.14em",
            margin: 0,
            marginBottom: "6px",
            textTransform: "uppercase",
          }}
        >
          Authentication Required
        </Dialog.Title>

        <Text as="p" size="2" style={{ color: "var(--text-secondary)", margin: "0 0 18px" }}>
          The Arena server rejected this session. Provide an Arena auth token to
          re-establish access.
        </Text>

        {error ? (
          <Text
            as="div"
            size="2"
            role="alert"
            style={{
              color: "var(--status-err)",
              backgroundColor: "var(--bg-surface)",
              border: "1px solid var(--status-err)",
              borderRadius: "6px",
              padding: "9px 12px",
              marginBottom: "16px",
              wordBreak: "break-word",
            }}
          >
            {error}
          </Text>
        ) : null}

        <form onSubmit={handleSubmit}>
          <label
            htmlFor="arena-token"
            style={{
              display: "block",
              color: "var(--text-muted)",
              fontSize: "11px",
              letterSpacing: "0.1em",
              textTransform: "uppercase",
              marginBottom: "8px",
            }}
          >
            ARENA AUTH TOKEN
          </label>
          <TextField.Root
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
            style={{
              fontFamily: "inherit",
              fontSize: "14px",
              padding: "11px 12px",
              color: "var(--text-primary)",
              backgroundColor: "var(--bg-canvas)",
              borderColor: "var(--border-default)",
            }}
            onChange={handleTokenChange}
          />

          <Text
            as="p"
            size="1"
            style={{
              color: "var(--text-muted)",
              lineHeight: 1.55,
              marginTop: "10px",
              marginBottom: "20px",
            }}
          >
            If the Arena server was bound to a non-loopback address, the auth
            token was printed exactly once to{" "}
            <Text
              as="span"
              weight="bold"
              style={{
                fontFamily: "inherit",
                color: "var(--accent-primary)",
                backgroundColor: "var(--bg-surface)",
                border: "1px solid var(--border-accent)",
                padding: "1px 5px",
                borderRadius: "4px",
              }}
            >
              fuzzerllm-arena
            </Text>{" "}
            stderr. Copy it from that output and paste it above.
          </Text>

          <Button
            type="submit"
            variant="solid"
            color="red"
            size="3"
            style={{
              width: "100%",
              fontFamily: "inherit",
              fontSize: "13px",
              fontWeight: 700,
              letterSpacing: "0.12em",
              textTransform: "uppercase",
              backgroundColor: "var(--accent-primary)",
            }}
          >
            <KeyRound size={16} strokeWidth={2.5} />
            Authenticate
          </Button>
        </form>
      </Dialog.Content>
    </Dialog.Root>
  );
};

export default AuthModal;
