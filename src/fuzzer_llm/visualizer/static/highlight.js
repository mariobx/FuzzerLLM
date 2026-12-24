// FuzzerLLM visualizer — pure-DOM syntax highlighter & code viewport (linear O(n) scanner).
(function (global) {
  "use strict";

  var MAX_HIGHLIGHT_LINES = 2500;
  var MAX_LINE_CHARS = 2000;

  var LANG_ALIASES = {
    py: "python", python: "python", pyw: "python", pyi: "python",
    c: "c", h: "c",
    cc: "cpp", cpp: "cpp", cxx: "cpp", hpp: "cpp", hxx: "cpp", hh: "cpp", "c++": "cpp",
    rs: "rust", rust: "rust",
    go: "go", golang: "go",
    js: "js", mjs: "js", cjs: "js", jsx: "js", javascript: "js",
    ts: "ts", mts: "ts", cts: "ts", tsx: "ts", typescript: "ts",
    kt: "kotlin", kts: "kotlin", kotlin: "kotlin",
    swift: "swift",
    sh: "bash", bash: "bash", zsh: "bash", shell: "bash",
    yml: "yaml", yaml: "yaml",
    dockerfile: "dockerfile",
    json: "json",
    md: "markdown", markdown: "markdown",
    dict: "dict",
    txt: "text", text: "text",
  };

  var LANG_DISPLAY = {
    python: "Python",
    c: "C",
    cpp: "C++",
    rust: "Rust",
    go: "Go",
    js: "JavaScript",
    ts: "TypeScript",
    kotlin: "Kotlin",
    swift: "Swift",
    bash: "Bash",
    yaml: "YAML",
    dockerfile: "Dockerfile",
    json: "JSON",
    markdown: "Markdown",
    dict: "Dict",
    text: "Text",
  };

  function makeSet(words) {
    var map = Object.create(null);
    words.split(" ").forEach(function (w) {
      if (w) map[w] = true;
    });
    return map;
  }

  var KEYWORDS = {
    python: makeSet("and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield True False None"),
    c: makeSet("auto break case char const continue default do double else enum extern float for goto if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while _Bool"),
    cpp: makeSet("alignas alignof auto bool break case catch char class const constexpr const_cast continue decltype default delete do double dynamic_cast else enum explicit export extern false float for friend goto if inline int long mutable namespace new noexcept nullptr operator override private protected public register reinterpret_cast return short signed sizeof static static_assert static_cast struct switch template this throw true try typedef typeid typename union unsigned using virtual void volatile while"),
    rust: makeSet("as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while"),
    go: makeSet("break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var true false nil iota"),
    js: makeSet("async await break case catch class const continue debugger default delete do else export extends false finally for from function if import in instanceof let new null of return static super switch this throw true try typeof undefined var void while with yield"),
    ts: makeSet("abstract as async await break case catch class const continue debugger declare default delete do else enum export extends false finally for from function if implements import in instanceof interface keyof let namespace new null of private protected public readonly return static super switch this throw true try type typeof undefined var void while with yield"),
    kotlin: makeSet("abstract annotation as break by catch class companion const constructor continue crossinline data do else enum external false final finally for fun get if import in infix inline inner interface internal is lateinit noinline null object open operator out override package private protected public reified return sealed set super suspend tailrec this throw true try typealias val var vararg when where while"),
    swift: makeSet("associatedtype as break case catch class continue default defer deinit do else enum extension fallthrough false fileprivate for func guard if import in init inout internal is let mutating nil open operator override private protocol public repeat rethrows return self Self static struct subscript super switch throw throws true try typealias var where while"),
    bash: makeSet("if then else elif fi for while until do done case esac in function select time export local readonly unset return exit set trap shift source eval exec"),
    yaml: makeSet("true false null yes no on off"),
    dockerfile: makeSet("FROM RUN CMD LABEL EXPOSE ENV ADD COPY ENTRYPOINT VOLUME USER WORKDIR ARG ONBUILD STOPSIGNAL HEALTHCHECK SHELL AS"),
    json: makeSet("true false null"),
  };

  var TYPES = {
    python: makeSet("int float str bytes bytearray bool list dict set tuple frozenset object type range Exception ValueError TypeError RuntimeError KeyError IndexError AssertionError MemoryError OSError len print isinstance issubclass getattr setattr hasattr min max sum abs open"),
    c: makeSet("size_t ssize_t ptrdiff_t int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t bool FILE NULL malloc calloc realloc free memcpy memmove memset strlen strcmp strncmp abort assert"),
    cpp: makeSet("std string string_view vector array map unordered_map set unordered_set span optional variant pair tuple unique_ptr shared_ptr size_t uint8_t int8_t uint16_t int16_t uint32_t int32_t uint64_t int64_t FuzzedDataProvider"),
    rust: makeSet("u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64 bool char str String Vec Box Option Result Some None Ok Err Slice Unstructured Arbitrary"),
    go: makeSet("bool byte complex64 complex128 error float32 float64 int int8 int16 int32 int64 rune string uint uint8 uint16 uint32 uint64 uintptr testing F T any"),
    js: makeSet("Array Object String Number Boolean Buffer Uint8Array Int8Array DataView Map Set Promise Error TypeError RangeError JSON Math console parseInt parseFloat"),
    ts: makeSet("any unknown never void string number boolean bigint symbol object Array Record Map Set Promise Buffer Uint8Array DataView Error JSON Math console"),
    kotlin: makeSet("Any Unit Nothing Boolean Byte Short Int Long Float Double Char String ByteArray IntArray List MutableList Map MutableMap Set Array FuzzedDataProvider Exception"),
    swift: makeSet("Any AnyObject Void Bool Int Int8 Int16 Int32 Int64 UInt UInt8 UInt16 UInt32 UInt64 Float Double String Data Array Dictionary Set Optional Error"),
  };

  var DEF_KEYWORDS = {
    python: makeSet("def class"),
    rust: makeSet("fn struct enum trait"),
    go: makeSet("func"),
    js: makeSet("function class"),
    ts: makeSet("function class interface"),
    kotlin: makeSet("fun class interface object"),
    swift: makeSet("func class struct enum protocol"),
  };

  var C_COMMENT_LANGS = makeSet("c cpp rust go js ts kotlin swift");
  var HASH_COMMENT_LANGS = makeSet("python bash yaml dockerfile dict");

  function detectLang(pathOrLang) {
    if (!pathOrLang) return "text";
    var raw = String(pathOrLang).trim().toLowerCase();
    if (LANG_ALIASES[raw]) return LANG_ALIASES[raw];
    var base = raw.split(/[\\/]/).pop() || raw;
    if (base === "dockerfile" || base.indexOf("dockerfile.") === 0 || base.endsWith(".dockerfile")) {
      return "dockerfile";
    }
    var dot = base.lastIndexOf(".");
    if (dot !== -1 && dot < base.length - 1) {
      var ext = base.slice(dot + 1);
      if (LANG_ALIASES[ext]) return LANG_ALIASES[ext];
    }
    return "text";
  }

  function appendTok(parent, text, cls) {
    if (!text) return;
    if (!cls) {
      parent.appendChild(document.createTextNode(text));
      return;
    }
    var span = document.createElement("span");
    span.className = cls;
    span.textContent = text;
    parent.appendChild(span);
  }

  function isIdentStart(ch) {
    var c = ch.charCodeAt(0);
    return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
  }

  function isIdentPart(ch) {
    var c = ch.charCodeAt(0);
    return isIdentStart(ch) || (c >= 48 && c <= 57);
  }

  function isDigit(ch) {
    var c = ch.charCodeAt(0);
    return c >= 48 && c <= 57;
  }

  function isHex(ch) {
    var c = ch.charCodeAt(0);
    return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
  }

  function scanQuoted(line, i, quote) {
    var j = i + 1;
    var n = line.length;
    while (j < n) {
      var ch = line[j];
      if (ch === "\\") {
        j += 2;
        continue;
      }
      if (ch === quote) {
        return j + 1;
      }
      j += 1;
    }
    return n;
  }

  function scanNumber(line, i) {
    var n = line.length;
    var j = i;
    if (line[j] === "0" && j + 1 < n && (line[j + 1] === "x" || line[j + 1] === "X")) {
      j += 2;
      while (j < n && (isHex(line[j]) || line[j] === "_")) j += 1;
      return j;
    }
    if (line[j] === "0" && j + 1 < n && (line[j + 1] === "b" || line[j + 1] === "B" || line[j + 1] === "o" || line[j + 1] === "O")) {
      j += 2;
      while (j < n && (isDigit(line[j]) || line[j] === "_")) j += 1;
      return j;
    }
    while (j < n && (isDigit(line[j]) || line[j] === "_")) j += 1;
    if (j < n && line[j] === "." && j + 1 < n && isDigit(line[j + 1])) {
      j += 1;
      while (j < n && (isDigit(line[j]) || line[j] === "_")) j += 1;
    }
    if (j < n && (line[j] === "e" || line[j] === "E")) {
      var k = j + 1;
      if (k < n && (line[k] === "+" || line[k] === "-")) k += 1;
      if (k < n && isDigit(line[k])) {
        j = k;
        while (j < n && isDigit(line[j])) j += 1;
      }
    }
    while (j < n && (line[j] === "u" || line[j] === "U" || line[j] === "l" || line[j] === "L" || line[j] === "f" || line[j] === "F")) {
      j += 1;
    }
    return j;
  }

  function tokenizeYamlLine(parent, line) {
    var trimmed = line.replace(/^\s+/, "");
    if (!trimmed) {
      appendTok(parent, line, "");
      return;
    }
    if (trimmed[0] === "#") {
      appendTok(parent, line, "tok-com");
      return;
    }
    var indent = line.length - trimmed.length;
    if (indent > 0) appendTok(parent, line.slice(0, indent), "");
    var colon = trimmed.indexOf(":");
    if (colon > 0 && /^[\w.\-\s"]+$/.test(trimmed.slice(0, colon))) {
      var key = trimmed.slice(0, colon + 1);
      var rest = trimmed.slice(colon + 1);
      appendTok(parent, key, "tok-dec");
      tokenizeGenericLine(parent, rest, "yaml", { mode: null });
      return;
    }
    tokenizeGenericLine(parent, trimmed, "yaml", { mode: null });
  }

  function tokenizeMarkdownLine(parent, line) {
    if (/^\s{0,3}#{1,6}\s/.test(line)) {
      appendTok(parent, line, "tok-dec");
      return;
    }
    if (/^\s*```/.test(line)) {
      appendTok(parent, line, "tok-com");
      return;
    }
    var i = 0;
    var n = line.length;
    var buf = "";
    while (i < n) {
      if (line[i] === "`") {
        if (buf) { appendTok(parent, buf, ""); buf = ""; }
        var end = line.indexOf("`", i + 1);
        if (end !== -1) {
          appendTok(parent, line.slice(i, end + 1), "tok-str");
          i = end + 1;
          continue;
        }
      }
      buf += line[i];
      i += 1;
    }
    if (buf) appendTok(parent, buf, "");
  }

  function tokenizeGenericLine(parent, line, lang, state) {
    var n = line.length;
    var i = 0;
    var plain = "";
    var kw = KEYWORDS[lang] || null;
    var types = TYPES[lang] || null;
    var defs = DEF_KEYWORDS[lang] || null;
    var allowCComment = !!C_COMMENT_LANGS[lang];
    var allowHashComment = !!HASH_COMMENT_LANGS[lang];
    var allowBacktick = lang === "js" || lang === "ts" || lang === "go";
    var prevWord = "";

    function flushPlain() {
      if (plain) {
        appendTok(parent, plain, "");
        plain = "";
      }
    }

    if (lang === "dockerfile" && !state.mode) {
      var trimmedDf = line.replace(/^\s+/, "");
      if (trimmedDf[0] === "#") {
        appendTok(parent, line, "tok-com");
        return;
      }
      var dfMatch = /^(\s*)([A-Za-z]+)(.*)$/.exec(line);
      if (dfMatch && kw && kw[dfMatch[2].toUpperCase()]) {
        appendTok(parent, dfMatch[1], "");
        appendTok(parent, dfMatch[2], "tok-dec");
        tokenizeGenericLine(parent, dfMatch[3], "bash", { mode: null });
        return;
      }
    }

    if ((lang === "c" || lang === "cpp") && !state.mode && /^\s*#/.test(line)) {
      appendTok(parent, line, "tok-dec");
      return;
    }

    if (lang === "rust" && !state.mode && /^\s*#!?\s*\[/.test(line)) {
      appendTok(parent, line, "tok-dec");
      return;
    }

    while (i < n) {
      if (state.mode === "block_comment") {
        var closeIdx = line.indexOf("*/", i);
        if (closeIdx === -1) {
          appendTok(parent, line.slice(i), "tok-com");
          return;
        }
        appendTok(parent, line.slice(i, closeIdx + 2), "tok-com");
        state.mode = null;
        i = closeIdx + 2;
        continue;
      }

      if (state.mode === "py_triple_dq" || state.mode === "py_triple_sq") {
        var delim = state.mode === "py_triple_dq" ? '"""' : "'''";
        var endTri = line.indexOf(delim, i);
        if (endTri === -1) {
          appendTok(parent, line.slice(i), "tok-str");
          return;
        }
        appendTok(parent, line.slice(i, endTri + 3), "tok-str");
        state.mode = null;
        i = endTri + 3;
        continue;
      }

      if (state.mode === "backtick") {
        var jbt = i;
        while (jbt < n) {
          if (line[jbt] === "\\" && lang !== "go") {
            jbt += 2;
            continue;
          }
          if (line[jbt] === "`") {
            appendTok(parent, line.slice(i, jbt + 1), "tok-str");
            state.mode = null;
            i = jbt + 1;
            break;
          }
          jbt += 1;
        }
        if (state.mode === "backtick") {
          appendTok(parent, line.slice(i), "tok-str");
          return;
        }
        continue;
      }

      var ch = line[i];

      if (allowCComment && ch === "/" && i + 1 < n) {
        if (line[i + 1] === "/") {
          flushPlain();
          appendTok(parent, line.slice(i), "tok-com");
          return;
        }
        if (line[i + 1] === "*") {
          flushPlain();
          var sameClose = line.indexOf("*/", i + 2);
          if (sameClose === -1) {
            appendTok(parent, line.slice(i), "tok-com");
            state.mode = "block_comment";
            return;
          }
          appendTok(parent, line.slice(i, sameClose + 2), "tok-com");
          i = sameClose + 2;
          continue;
        }
      }

      if (allowHashComment && ch === "#") {
        flushPlain();
        appendTok(parent, line.slice(i), "tok-com");
        return;
      }

      if (lang === "python" && (ch === '"' || ch === "'")) {
        var tq = ch + ch + ch;
        if (line.slice(i, i + 3) === tq) {
          flushPlain();
          var closeTri = line.indexOf(tq, i + 3);
          if (closeTri === -1) {
            appendTok(parent, line.slice(i), "tok-str");
            state.mode = ch === '"' ? "py_triple_dq" : "py_triple_sq";
            return;
          }
          appendTok(parent, line.slice(i, closeTri + 3), "tok-str");
          i = closeTri + 3;
          continue;
        }
      }

      if (ch === '"' || ch === "'") {
        // Avoid treating Rust lifetime annotations like 'a as strings
        if (lang === "rust" && ch === "'" && i + 1 < n && isIdentStart(line[i + 1]) && line[i + 2] !== "'") {
          flushPlain();
          var jl = i + 1;
          while (jl < n && isIdentPart(line[jl])) jl += 1;
          appendTok(parent, line.slice(i, jl), "tok-type");
          i = jl;
          continue;
        }
        flushPlain();
        var qEnd = scanQuoted(line, i, ch);
        appendTok(parent, line.slice(i, qEnd), "tok-str");
        i = qEnd;
        prevWord = "";
        continue;
      }

      if (allowBacktick && ch === "`") {
        flushPlain();
        var kbt = i + 1;
        var found = false;
        while (kbt < n) {
          if (line[kbt] === "\\" && lang !== "go") {
            kbt += 2;
            continue;
          }
          if (line[kbt] === "`") {
            appendTok(parent, line.slice(i, kbt + 1), "tok-str");
            i = kbt + 1;
            found = true;
            break;
          }
          kbt += 1;
        }
        if (!found) {
          appendTok(parent, line.slice(i), "tok-str");
          state.mode = "backtick";
          return;
        }
        continue;
      }

      if (ch === "@" && i + 1 < n && isIdentStart(line[i + 1]) &&
          (lang === "python" || lang === "js" || lang === "ts" || lang === "kotlin" || lang === "swift")) {
        flushPlain();
        var ja = i + 1;
        while (ja < n && (isIdentPart(line[ja]) || line[ja] === ".")) ja += 1;
        appendTok(parent, line.slice(i, ja), "tok-dec");
        i = ja;
        continue;
      }

      if (isDigit(ch)) {
        flushPlain();
        var nEnd = scanNumber(line, i);
        appendTok(parent, line.slice(i, nEnd), "tok-num");
        i = nEnd;
        prevWord = "";
        continue;
      }

      if (isIdentStart(ch)) {
        var jw = i + 1;
        while (jw < n && isIdentPart(line[jw])) jw += 1;
        var word = line.slice(i, jw);
        var nextNonSpace = jw;
        while (nextNonSpace < n && (line[nextNonSpace] === " " || line[nextNonSpace] === "\t")) nextNonSpace += 1;
        var cls = "";
        if (kw && kw[word]) {
          cls = "tok-kw";
        } else if (defs && defs[prevWord]) {
          cls = "tok-fn";
        } else if (types && types[word]) {
          cls = "tok-type";
        } else if (lang === "json" && line[nextNonSpace] === ":") {
          cls = "tok-dec";
        } else if (line[nextNonSpace] === "(" && lang !== "yaml" && lang !== "json") {
          cls = "tok-fn";
        }
        if (cls) {
          flushPlain();
          appendTok(parent, word, cls);
        } else {
          plain += word;
        }
        prevWord = word;
        i = jw;
        continue;
      }

      plain += ch;
      if (ch !== " " && ch !== "\t") prevWord = "";
      i += 1;
    }
    flushPlain();
  }

  function tokenizeLine(parent, line, lang, state) {
    if (lang === "text" || lang === "dict") {
      if (lang === "dict" && /^\s*#/.test(line)) {
        appendTok(parent, line, "tok-com");
      } else if (lang === "dict" && line.indexOf('"') !== -1) {
        tokenizeGenericLine(parent, line, "dict", state);
      } else {
        appendTok(parent, line, "");
      }
      return;
    }
    if (lang === "yaml") {
      tokenizeYamlLine(parent, line);
      return;
    }
    if (lang === "markdown") {
      tokenizeMarkdownLine(parent, line);
      return;
    }
    tokenizeGenericLine(parent, line, lang, state);
  }

  function copyText(text, onDone) {
    var payload = String(text || "");
    function done(ok) {
      if (typeof onDone === "function") onDone(ok);
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(payload).then(
        function () { done(true); },
        function () { fallbackCopy(payload, done); }
      );
      return;
    }
    fallbackCopy(payload, done);
  }

  function fallbackCopy(payload, done) {
    try {
      var ta = document.createElement("textarea");
      ta.value = payload;
      ta.setAttribute("readonly", "readonly");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand && document.execCommand("copy");
      document.body.removeChild(ta);
      done(!!ok);
    } catch (_err) {
      done(false);
    }
  }

  function makeBtn(label, cls, onClick) {
    var b = document.createElement("button");
    b.type = "button";
    b.className = cls || "code-action-btn";
    b.textContent = label;
    if (onClick) b.addEventListener("click", onClick);
    return b;
  }

  function renderCodeView(container, code, options) {
    if (!container) return null;
    while (container.firstChild) container.removeChild(container.firstChild);

    var opts = options || {};
    var lang = detectLang(opts.language || opts.title || "text");
    var startLine = Number.isFinite(Number(opts.startLine)) ? Number(opts.startLine) : 1;
    var wrapped = !!opts.wrapped;
    var showHeader = opts.showHeader !== false;
    var maxLines = opts.maxHighlightLines || MAX_HIGHLIGHT_LINES;
    var maxChars = opts.maxLineChars || MAX_LINE_CHARS;

    var root = document.createElement("div");
    root.className = wrapped ? "code-view code-wrap" : "code-view";
    root.dataset.language = lang;

    var text = code === undefined || code === null ? "" : String(code);
    var hasCode = text.length > 0;
    var lines = hasCode ? text.split(/\r?\n/) : [];
    if (lines.length > 1 && lines[lines.length - 1] === "") {
      lines.pop();
    }

    if (showHeader) {
      var header = document.createElement("div");
      header.className = "code-card-header";

      var left = document.createElement("div");
      left.className = "brand-group";
      if (opts.title) {
        var titleEl = document.createElement("span");
        titleEl.className = "code-card-title";
        titleEl.textContent = opts.title;
        left.appendChild(titleEl);
      }
      var langBadge = document.createElement("span");
      langBadge.className = "lang-tag";
      langBadge.textContent = LANG_DISPLAY[lang] || lang.toUpperCase();
      left.appendChild(langBadge);
      if (opts.badge) {
        var extraBadge = document.createElement("span");
        extraBadge.className = "count-tag";
        extraBadge.textContent = opts.badge;
        left.appendChild(extraBadge);
      }
      header.appendChild(left);

      var right = document.createElement("div");
      right.className = "verdict-actions";
      if (hasCode) {
        var countEl = document.createElement("span");
        countEl.className = "code-card-meta";
        countEl.textContent = lines.length + (lines.length === 1 ? " line" : " lines");
        right.appendChild(countEl);
      }
      if (opts.showWrap) {
        var wrapBtn = makeBtn(wrapped ? "Unwrap" : "Wrap", "btn-subtle", function () {
          wrapped = !wrapped;
          root.classList.toggle("code-wrap", wrapped);
          wrapBtn.textContent = wrapped ? "Unwrap" : "Wrap";
          if (typeof opts.onWrapChange === "function") opts.onWrapChange(wrapped);
        });
        right.appendChild(wrapBtn);
      }
      if (hasCode) {
        var copyBtn = makeBtn("Copy", "btn-subtle", function () {
          copyText(text, function (ok) {
            copyBtn.textContent = ok ? "Copied" : "Copy failed";
            setTimeout(function () { copyBtn.textContent = "Copy"; }, 1200);
            if (typeof opts.onCopy === "function") opts.onCopy(ok, text);
          });
        });
        right.appendChild(copyBtn);
      }
      header.appendChild(right);
      root.appendChild(header);
    }

    if (!hasCode) {
      var empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = opts.emptyMessage || "No code available.";
      root.appendChild(empty);
      container.appendChild(root);
      return root;
    }

    var table = document.createElement("table");
    table.className = "code-table";
    table.setAttribute("role", "region");
    table.setAttribute("aria-label", opts.title || "Source code");

    var tbody = document.createElement("tbody");
    var state = { mode: null };
    var frag = document.createDocumentFragment();
    var lineCount = lines.length;
    for (var i = 0; i < lineCount; i++) {
      var row = document.createElement("tr");

      var num = document.createElement("td");
      num.className = "code-linenum";
      num.textContent = String(startLine + i);
      row.appendChild(num);

      var content = document.createElement("td");
      content.className = "code-text";
      var rawLine = lines[i];
      if (!rawLine) {
        content.appendChild(document.createTextNode(" "));
      } else if (i < maxLines && rawLine.length <= maxChars) {
        tokenizeLine(content, rawLine, lang, state);
      } else {
        content.appendChild(document.createTextNode(rawLine));
      }
      row.appendChild(content);
      frag.appendChild(row);
    }

    tbody.appendChild(frag);
    table.appendChild(tbody);
    root.appendChild(table);
    container.appendChild(root);
    return root;
  }

  global.FuzzerHighlight = {
    renderCodeView: renderCodeView,
    detectLang: detectLang,
    copyText: copyText,
  };
})(window);
