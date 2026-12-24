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

  function connectEventStream(handlers) {
    var onStatus = handlers.onStatus || function () {};
    var onMessage = handlers.onMessage || function () {};
    if (typeof EventSource === "undefined") {
      onStatus("Offline", false);
      return null;
    }
    var source;
    try {
      source = new EventSource("api/events");
    } catch (err) {
      onStatus("Offline", false);
      return null;
    }
    source.onopen = function () {
      onStatus("Connected", true);
    };
    source.onerror = function () {
      onStatus("Reconnecting", false);
      if (source.readyState === EventSource.CLOSED) {
        setTimeout(function () {
          connectEventStream(handlers);
        }, 5000);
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
    return source;
  }

  global.FuzzerApi = {
    fetchTabs: fetchTabs,
    fetchTab: fetchTab,
    fetchRanking: fetchRanking,
    fetchFiltered: fetchFiltered,
    connectEventStream: connectEventStream,
  };
})(window);
