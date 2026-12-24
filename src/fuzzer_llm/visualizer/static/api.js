// FuzzerLLM visualizer — API fetch and SSE stream helpers (relative paths only).
(function (global) {
  "use strict";

  var MAX_SSE_RETRIES = 10;
  var SSE_BASE_BACKOFF_MS = 1000;
  var SSE_MAX_BACKOFF_MS = 15000;

  function fetchJson(url) {
    return fetch(url).then(function (res) {
      if (!res.ok) throw new Error("HTTP " + res.status);
      return res.json();
    });
  }

  function fetchTabs() {
    return fetchJson("api/tabs");
  }

  function fetchTab(index) {
    return fetchJson("api/tab/" + encodeURIComponent(index));
  }

  function fetchRanking() {
    return fetchJson("api/ranking");
  }

  function fetchFiltered(page, pageSize, query) {
    var url =
      "api/filtered?page=" +
      encodeURIComponent(page) +
      "&page_size=" +
      encodeURIComponent(pageSize) +
      "&q=" +
      encodeURIComponent(query || "");
    return fetchJson(url);
  }

  function fetchCompliance() {
    return fetchJson("api/compliance").catch(function () {
      return { projects: {}, compliant_count: 0, total: 0 };
    });
  }

  function fetchSummary() {
    return fetchJson("api/summary").catch(function () {
      return {};
    });
  }

  function fetchSmokeSummary() {
    return fetchJson("api/smoke-summary").catch(function () {
      return {};
    });
  }

  function connectSSE(onEvent, onStatus) {
    var emitEvent = typeof onEvent === "function" ? onEvent : function () {};
    var emitStatus = typeof onStatus === "function" ? onStatus : function () {};

    if (typeof EventSource === "undefined") {
      emitStatus("Offline", false);
      return { close: function () {} };
    }

    var state = {
      source: null,
      attempts: 0,
      timer: null,
      stopped: false,
    };

    function scheduleReconnect() {
      if (state.stopped) return;
      if (state.attempts >= MAX_SSE_RETRIES) {
        emitStatus("Offline", false);
        return;
      }
      state.attempts += 1;
      var delay = Math.min(
        SSE_BASE_BACKOFF_MS * Math.pow(2, state.attempts - 1),
        SSE_MAX_BACKOFF_MS
      );
      emitStatus("Reconnecting (" + state.attempts + "/" + MAX_SSE_RETRIES + ")", false);
      state.timer = setTimeout(function () {
        state.timer = null;
        open();
      }, delay);
    }

    function open() {
      if (state.stopped) return;
      var source;
      try {
        source = new EventSource("api/events");
      } catch (_err) {
        scheduleReconnect();
        return;
      }
      state.source = source;

      source.addEventListener("open", function () {
        state.attempts = 0;
        emitStatus("Connected", true);
      });

      source.addEventListener("error", function () {
        if (source.readyState === EventSource.CLOSED) {
          scheduleReconnect();
        } else {
          emitStatus("Reconnecting", false);
        }
      });

      source.addEventListener("message", function (event) {
        var payload = null;
        try {
          payload = JSON.parse(event.data);
        } catch (_err) {
          payload = null;
        }
        emitEvent(payload);
      });
    }

    open();
    return {
      close: function () {
        state.stopped = true;
        if (state.timer) {
          clearTimeout(state.timer);
          state.timer = null;
        }
        if (state.source) {
          state.source.close();
          state.source = null;
        }
      },
    };
  }

  function connectEventStream(handlers) {
    var h = handlers || {};
    return connectSSE(h.onMessage, h.onStatus);
  }

  global.FuzzerApi = {
    MAX_SSE_RETRIES: MAX_SSE_RETRIES,
    fetchJson: fetchJson,
    fetchTabs: fetchTabs,
    fetchTab: fetchTab,
    fetchRanking: fetchRanking,
    fetchFiltered: fetchFiltered,
    fetchCompliance: fetchCompliance,
    fetchSummary: fetchSummary,
    fetchSmokeSummary: fetchSmokeSummary,
    connectSSE: connectSSE,
    connectEventStream: connectEventStream,
  };
})(window);
