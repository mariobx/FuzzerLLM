// FuzzerLLM visualizer — API fetch and SSE stream helpers (relative paths only).
(function (global) {
  "use strict";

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

  var MAX_SSE_RETRIES = 10;
  var SSE_BASE_BACKOFF_MS = 1000;
  var SSE_MAX_BACKOFF_MS = 15000;

  function connectEventStream(handlers) {
    var onStatus = handlers.onStatus || function () {};
    var onMessage = handlers.onMessage || function () {};
    if (typeof EventSource === "undefined") {
      onStatus("Offline", false);
      return null;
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
        onStatus("Offline", false);
        return;
      }
      state.attempts += 1;
      var delay = Math.min(
        SSE_BASE_BACKOFF_MS * Math.pow(2, state.attempts - 1),
        SSE_MAX_BACKOFF_MS
      );
      onStatus("Reconnecting (" + state.attempts + "/" + MAX_SSE_RETRIES + ")", false);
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
      } catch (err) {
        scheduleReconnect();
        return;
      }
      state.source = source;
      source.onopen = function () {
        state.attempts = 0;
        onStatus("Connected", true);
      };
      source.onerror = function () {
        if (source.readyState === EventSource.CLOSED) {
          scheduleReconnect();
        } else {
          onStatus("Reconnecting", false);
        }
      };
      source.onmessage = function (event) {
        var payload = null;
        try {
          payload = JSON.parse(event.data);
        } catch (err) {
          payload = null;
        }
        onMessage(payload);
      };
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

  global.FuzzerApi = {
    fetchTabs: fetchTabs,
    fetchTab: fetchTab,
    fetchRanking: fetchRanking,
    fetchFiltered: fetchFiltered,
    connectEventStream: connectEventStream,
  };
})(window);
