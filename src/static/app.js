/* Link Defuser front-end: form handling, plain-English result rendering,
   session-only recent checks, and theme switching. No user-supplied string is
   ever inserted as a clickable link; all dynamic text is escaped. */
(function () {
  "use strict";

  var THEME_KEY = "linkdefuser.theme";
  var RECENT_KEY = "linkdefuser.recent.v1";
  var RECENT_LIMIT = 6;
  var FIELD_CODES = ["EMPTY_URL", "INVALID_URL", "URL_TOO_LONG", "UNSUPPORTED_SCHEME"];

  var ICONS = {
    safe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 5 6v5c0 4.4 2.9 8.3 7 9.7 4.1-1.4 7-5.3 7-9.7V6l-7-3Z"/><path d="m9 12 2.2 2.2L15.2 10"/></svg>',
    suspicious: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4 3.4 19.2h17.2L12 4Z"/><path d="M12 10v4.2"/><circle cx="12" cy="16.9" r="0.5" fill="currentColor"/></svg>',
    dangerous: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8.6 3h6.8L21 8.6v6.8L15.4 21H8.6L3 15.4V8.6L8.6 3Z"/><path d="m9.4 9.4 5.2 5.2m0-5.2-5.2 5.2"/></svg>',
    unknown: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8.6"/><path d="M9.6 9.6a2.5 2.5 0 1 1 3.7 2.2c-.7.4-1.2 1-1.2 1.8"/><circle cx="12" cy="16.8" r="0.5" fill="currentColor"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2.2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12.5 4.6 4.6L19 6.8"/></svg>',
    arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14m-5.5-5.5L19 12l-5.5 5.5"/></svg>',
    route: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="6" cy="18" r="2.4"/><circle cx="18" cy="6" r="2.4"/><path d="M8.4 18H14a3.5 3.5 0 0 0 0-7H9.5a3.5 3.5 0 0 1 0-7H15.6"/></svg>',
    flag: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5.5 21V4m0 0h12l-2.2 4 2.2 4h-12"/></svg>',
    spark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3.2 13.8 9l5.8 1.8-5.8 1.8L12 18.4l-1.8-5.8L4.4 10.8 10.2 9 12 3.2Z"/><path d="M18.6 16.2v3.6m-1.8-1.8h3.6"/></svg>',
    advice: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3.2 4.5 6v5.2c0 4.3 3 8 7.5 9.6 4.5-1.6 7.5-5.3 7.5-9.6V6L12 3.2Z"/><path d="M12 8.4v4.3"/><circle cx="12" cy="15.8" r="0.5" fill="currentColor"/></svg>',
    alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5"/><circle cx="12" cy="16.5" r="0.5" fill="currentColor"/></svg>',
    recheck: '<svg class="recheck-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 6.3"/><path d="M20 4.5V11h-6.2"/></svg>',
    lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="10.5" width="14" height="10" rx="2.4"/><path d="M8.2 10.5V8a3.8 3.8 0 0 1 7.6 0v2.5"/></svg>'
  };

  var form = document.getElementById("check-form");
  var input = document.getElementById("url-input");
  var inputRow = document.getElementById("input-row");
  var fieldError = document.getElementById("url-error");
  var submitButton = document.getElementById("check-submit");
  var buttonLabel = submitButton.querySelector(".button-label");
  var spinner = submitButton.querySelector(".spinner");
  var requestError = document.getElementById("request-error");
  var resultRegion = document.getElementById("result-region");
  var announcer = document.getElementById("status-announcer");
  var dateNote = document.getElementById("model-note");
  var chips = Array.prototype.slice.call(document.querySelectorAll(".chip"));
  var recentSection = document.getElementById("recent");
  var recentList = document.getElementById("recent-list");
  var clearRecentButton = document.getElementById("clear-recent");
  var themeToggle = document.getElementById("theme-toggle");
  var lastRequestUrl = null;
  var loading = false;

  /* ---------- helpers ---------- */

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function defang(url) {
    return String(url || "")
      .replace(/https:\/\//gi, "hxxps://")
      .replace(/http:\/\//gi, "hxxp://")
      .replace(/\./g, "[.]");
  }

  function clampPercent(value) {
    var n = Number(value);
    if (!isFinite(n)) return 0;
    return Math.max(0, Math.min(100, n));
  }

  function formatScore(value) {
    var n = Number(value);
    if (!isFinite(n)) return "";
    return Math.abs(n - Math.round(n)) < 0.05 ? String(Math.round(n)) : n.toFixed(1);
  }

  function announce(message) {
    if (!announcer) return;
    announcer.textContent = "";
    window.setTimeout(function () { announcer.textContent = message; }, 40);
  }

  function verdictKey(data) {
    var key = data && data.verdict && data.verdict.key;
    return ["safe", "suspicious", "dangerous", "unknown"].indexOf(key) !== -1 ? key : "unknown";
  }

  /* ---------- errors + loading ---------- */

  function clearFieldError() {
    inputRow.classList.remove("has-error");
    input.removeAttribute("aria-invalid");
    fieldError.hidden = true;
    fieldError.innerHTML = "";
  }

  function showFieldError(message) {
    inputRow.classList.add("has-error");
    input.setAttribute("aria-invalid", "true");
    fieldError.innerHTML = ICONS.alert + "<span>" + esc(message) + "</span>";
    fieldError.hidden = false;
    input.focus();
  }

  function clearRequestError() {
    requestError.hidden = true;
    requestError.innerHTML = "";
  }

  function showRequestError(message, requestId, retryUrl) {
    requestError.innerHTML =
      ICONS.alert +
      '<div><strong>We couldn\u2019t finish that check</strong>' +
      "<p>" + esc(message) + "</p>" +
      (requestId ? '<p class="ref">Reference: ' + esc(requestId) + "</p>" : "") +
      (retryUrl ? '<button type="button" class="retry-button" id="retry-button">Try again</button>' : "") +
      "</div>";
    requestError.hidden = false;
    var retry = document.getElementById("retry-button");
    if (retry) {
      retry.addEventListener("click", function () { runCheck(retryUrl); });
      retry.focus();
    }
    announce("Error. " + message);
  }

  function setLoading(isLoading) {
    loading = isLoading;
    submitButton.disabled = isLoading;
    submitButton.setAttribute("aria-busy", isLoading ? "true" : "false");
    buttonLabel.textContent = isLoading ? "Checking\u2026" : "Check link";
    spinner.hidden = !isLoading;
    chips.forEach(function (chip) { chip.disabled = isLoading; });
    if (isLoading) {
      clearFieldError();
      clearRequestError();
      resultRegion.hidden = true;
      resultRegion.innerHTML = "";
      announce("Checking your link\u2026");
    }
  }

  /* ---------- result rendering ---------- */

  function metricsHtml(data) {
    var key = verdictKey(data);
    var risk = data.risk || {};
    var level = risk.level || { key: "unknown", label: "Not rated" };
    var score = risk.score;

    if (key === "unknown" || score == null) {
      return '<div class="result-metrics"><p class="unrated-note"><strong>Not rated.</strong> ' +
        "Private and local network addresses are reported for what they are, but this tool doesn\u2019t give them a safety score or a confidence rating.</p></div>";
    }

    var safeScore = clampPercent(score);
    var riskClass = "risk-" + esc(level.key || "unknown");
    var metrics = '<div class="result-metrics">';

    if (data.confidence && data.confidence.score != null) {
      var conf = clampPercent(data.confidence.score);
      var confText = formatScore(conf);
      metrics +=
        '<div class="metric">' +
          '<div class="metric-head"><span class="metric-label">Confidence in verdict</span>' +
          '<span class="metric-value">' + esc(confText) + "%</span></div>" +
          '<div class="meter" role="img" aria-label="Confidence in this verdict: ' + esc(confText) + ' percent"><span style="width:' + conf + '%"></span></div>' +
          '<p class="metric-note">How sure the check is about this verdict. It never claims 100% certainty.</p>' +
        "</div>";
    }

    metrics +=
      '<div class="metric">' +
        '<div class="metric-head"><span class="metric-label">Risk level</span>' +
        '<span class="risk-badge ' + riskClass + '">' + esc(level.label || "Not rated") + "</span></div>" +
        '<div class="meter risk-meter ' + riskClass + '" role="img" aria-label="Risk score: ' + esc(formatScore(score)) + ' out of 100. ' + esc(level.label || "") + ' risk."><span style="width:' + safeScore + '%"></span></div>' +
        '<p class="metric-note">Threat score ' + esc(formatScore(score)) + " out of 100.</p>" +
      "</div>";

    metrics += "</div>";
    return metrics;
  }

  function signalsHtml(signals, extraClass) {
    var items = Array.isArray(signals) ? signals : [];
    if (!items.length) return "";
    return '<ol class="signals' + (extraClass ? " " + extraClass : "") + '">' + items.map(function (signal, index) {
      return '<li class="signal">' +
        '<span class="signal-index" aria-hidden="true">' + (index + 1) + "</span>" +
        '<div><span class="signal-title">' + esc(signal.title) + "</span>" +
        '<p class="signal-detail">' + esc(signal.detail) + "</p></div></li>";
    }).join("") + "</ol>";
  }

  function hopsHtml(hops) {
    if (!Array.isArray(hops) || !hops.length) return "";
    return '<ol class="hop-list" aria-label="Redirect steps">' + hops.map(function (hop) {
      var method = hop.method === "embedded redirect" ? "Redirect inside the address" : "Redirect header";
      return "<li><span>Step:</span> <code>" + esc(hop.from_host) + "</code> " + ICONS.arrow +
        " <code>" + esc(hop.to_host) + '</code> <span class="hop-method">' + esc(method) + "</span></li>";
    }).join("") + "</ol>";
  }

  function routeHtml(originalDefanged, finalDefanged, hops) {
    return '<div class="route">' +
        '<div class="route-node"><span class="route-tag">Link you pasted</span><code>' + esc(originalDefanged) + "</code></div>" +
        '<div class="route-arrow" aria-hidden="true">' + ICONS.arrow + "</div>" +
        '<div class="route-node"><span class="route-tag">Final destination</span><code>' + esc(finalDefanged) + "</code></div>" +
      "</div>" + hopsHtml(hops);
  }

  function destinationHtml(data) {
    var dest = data.destination || {};
    if (!dest.attempted || dest.status === "not_needed") return "";

    if (dest.status === "expanded" && dest.final_defanged_url) {
      var route = routeHtml(data.original_defanged_url, dest.final_defanged_url, dest.hops);

      if (dest.is_primary) {
        return '<section class="destination-panel destination-primary" aria-label="Where this link really goes">' +
          '<div class="dest-head"><p class="dest-kicker">' + ICONS.route + " Where this link really goes</p></div>" +
          '<p class="dest-lead">The link you pasted redirects to a different address. We followed only the redirect information, never opening the final page. The verdict above is for that destination.</p>' +
          route + "</section>";
      }

      var assessment = dest.assessment;
      if (!assessment) {
        return '<section class="destination-panel" aria-label="Destination found">' +
          '<div class="dest-head"><p class="dest-kicker">' + ICONS.route + " Where this link really goes</p></div>" +
          '<p class="dest-lead">We followed the redirect without opening the final page.</p>' + route + "</section>";
      }

      var aKey = verdictKey(assessment);
      var aVerdict = assessment.verdict || {};
      var aRisk = assessment.risk || {};
      var aLevel = aRisk.level || { key: "unknown", label: "Not rated" };
      var aWhy = assessment.why || {};
      var aRule = aWhy.rule || {};
      var lead = aKey === "safe"
        ? "We followed the redirect without opening the final page. The destination itself shows no strong warning signs, but the link you were sent was still hiding where it leads \u2014 so the caution above stands."
        : "We followed the redirect without opening the final page. The verdict above is still for the link you pasted. Here is what we found at the destination:";

      var facts = '<span class="dest-fact">Risk <strong>' + esc(aLevel.label || "Not rated") +
        (aRisk.score != null ? " \u00b7 " + esc(formatScore(aRisk.score)) + "/100" : "") + "</strong></span>";
      if (assessment.confidence && assessment.confidence.score != null) {
        facts += '<span class="dest-fact">Confidence <strong>' + esc(formatScore(assessment.confidence.score)) + "%</strong></span>";
      }

      var ruleLine = aRule.name
        ? "<p class=\"dest-rule\"><strong>" + esc(aRule.name) + ".</strong> " + esc(aRule.explanation || "") + "</p>"
        : "";

      var destUrlCopy =
        '<div class="url-panel">' +
          '<div class="url-panel-head"><span class="url-label">' + ICONS.lock + " Destination, made safe to read</span>" +
          '<button type="button" class="copy-button" data-copy="' + esc(dest.final_defanged_url) + '" data-copy-label="Copy">' + ICONS.copy + " Copy</button></div>" +
          '<code class="defang-url">' + esc(dest.final_defanged_url) + "</code>" +
        "</div>";

      return '<section class="destination-panel" aria-label="Where this link really goes">' +
        '<div class="dest-head"><p class="dest-kicker">' + ICONS.route + " Where this link really goes</p>" +
        '<span class="mini-verdict verdict-' + aKey + '">' + ICONS[aKey] + esc(aVerdict.label || "Not assessed") + "</span></div>" +
        '<p class="dest-lead">' + esc(lead) + "</p>" +
        route +
        '<div class="dest-assessment">' +
          "<h4>What we found at the destination</h4>" +
          '<p class="dest-assessment-summary">' + esc(aVerdict.summary || "") + "</p>" +
          '<div class="dest-facts">' + facts + "</div>" +
          destUrlCopy +
          '<div class="dest-why" style="margin-top:0.9rem">' + ruleLine + signalsHtml(aWhy.signals, "dest-signals") + "</div>" +
          (assessment.advice ? '<p class="dest-advice"><strong>If you visit the destination:</strong> ' + esc(assessment.advice) + "</p>" : "") +
        "</div></section>";
    }

    return '<section class="destination-panel destination-note" aria-label="Destination lookup">' +
      '<div class="dest-head"><p class="dest-kicker">' + ICONS.route + " We couldn\u2019t look ahead</p></div>" +
      '<p class="dest-lead">' + esc(dest.message || "We couldn\u2019t reveal where this link leads.") + " The verdict above is for the link you pasted, and the final page was not opened.</p>" +
      "</section>";
  }

  function renderResult(data, meta) {
    var key = verdictKey(data);
    var verdict = data.verdict || {};
    var why = data.why || {};
    var rule = why.rule || { fired: false, name: "", explanation: "" };
    var dest = data.destination || {};
    var expanded = Boolean(data.was_expanded);

    var kicker = "Result";
    if (expanded && dest.is_primary) kicker = "Result for the final destination";
    else if (expanded) kicker = "Result for the link you pasted";

    var whyHeading = "Why was this flagged?";
    if (key === "safe") whyHeading = "Why this looks safe";
    else if (key === "unknown") whyHeading = "What this means";

    var urlLabel = expanded && dest.is_primary ? "Final destination, defanged" : "Link checked, defanged";
    var urlNote = expanded && !dest.is_primary
      ? "This is the link you pasted, with dots and http(s) broken up so it can\u2019t be clicked by accident. The destination we found is shown below."
      : "Dots and http(s) are broken up on purpose so this text can\u2019t be clicked by accident. Use Copy to share it safely.";

    var ruleStatus = rule.fired ? "Rule triggered" : "Model only";
    var ruleHtml =
      '<div class="rule-box">' +
        '<span class="rule-flag" aria-hidden="true">' + ICONS.flag + "</span>" +
        '<div class="rule-copy"><p class="rule-name">' + esc(rule.name || "No special rule matched") +
        '<span class="rule-status">' + esc(ruleStatus) + "</span></p>" +
        '<p class="rule-explanation">' + esc(rule.explanation || "") + "</p></div>" +
      "</div>";

    var modelName = (meta && meta.model) || (data.analysis && data.analysis.model_used) || "the classifier";
    var requestRef = meta && meta.request_id ? " \u00b7 Reference " + esc(meta.request_id) : "";

    return '<article class="result-card verdict-' + key + '" aria-labelledby="result-heading">' +
      '<header class="result-top">' +
        '<div class="verdict-mark" aria-hidden="true">' + ICONS[key] + "</div>" +
        '<div class="verdict-copy">' +
          '<p class="result-kicker">' + esc(kicker) + "</p>" +
          '<h2 class="verdict-title" id="result-heading">' + esc(verdict.label || "Not assessed") + "</h2>" +
          '<p class="verdict-summary">' + esc(verdict.summary || "") + "</p>" +
        "</div>" +
      "</header>" +
      metricsHtml(data) +
      '<div class="result-body">' +
        '<div class="url-panel">' +
          '<div class="url-panel-head"><span class="url-label">' + ICONS.lock + " " + esc(urlLabel) + "</span>" +
            '<button type="button" class="copy-button" data-copy="' + esc(data.defanged_url) + '" data-copy-label="Copy">' + ICONS.copy + " Copy</button>" +
          "</div>" +
          '<div class="defang-row"><code class="defang-url">' + esc(data.defanged_url) + "</code></div>" +
          '<p class="url-note">' + esc(urlNote) + "</p>" +
        "</div>" +
        destinationHtml(data) +
        '<section class="why-section" aria-labelledby="why-heading">' +
          '<h3 class="why-heading" id="why-heading">' + ICONS.spark + " " + esc(whyHeading) + "</h3>" +
          ruleHtml + signalsHtml(why.signals, "signals") +
        "</section>" +
        '<section class="advice-box" aria-labelledby="advice-heading">' +
          '<span class="advice-icon" aria-hidden="true">' + ICONS.advice + "</span>" +
          '<div><h3 class="advice-heading" id="advice-heading">What to do next</h3>' +
          '<p class="advice-text">' + esc(data.advice || "") + "</p></div>" +
        "</section>" +
        '<div class="result-footnote"><span>Checked with ' + esc(modelName) + requestRef + "</span>" +
          '<button type="button" class="secondary-button" data-action="check-another">Check another link ' + ICONS.arrow + "</button></div>" +
      "</div>" +
    "</article>";
  }

  /* ---------- recent checks (sessionStorage only) ---------- */

  function readRecent() {
    try {
      var parsed = JSON.parse(window.sessionStorage.getItem(RECENT_KEY) || "[]");
      if (!Array.isArray(parsed)) return [];
      return parsed.filter(function (item) {
        return item && typeof item.url === "string" && typeof item.key === "string" && typeof item.label === "string";
      }).slice(0, RECENT_LIMIT);
    } catch (err) {
      return [];
    }
  }

  function writeRecent(items) {
    try {
      window.sessionStorage.setItem(RECENT_KEY, JSON.stringify(items));
    } catch (err) {
      /* Storage can be unavailable in private browsing; history simply won't persist. */
    }
  }

  function renderRecent() {
    var items = readRecent();
    if (!items.length) {
      recentSection.hidden = true;
      recentList.innerHTML = "";
      return;
    }
    recentSection.hidden = false;
    recentList.innerHTML = items.map(function (item) {
      var key = ["safe", "suspicious", "dangerous", "unknown"].indexOf(item.key) !== -1 ? item.key : "unknown";
      var time = "";
      try {
        time = new Date(item.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      } catch (err) { time = ""; }
      return '<li><button type="button" class="recent-item" data-url="' + esc(item.url) + '" aria-label="Check ' + esc(defang(item.url)) + " again. Last result: " + esc(item.label) + '">' +
        '<span class="recent-dot ' + key + '" aria-hidden="true"></span>' +
        '<span class="recent-url">' + esc(defang(item.url)) + "</span>" +
        '<span class="recent-meta"><span class="recent-verdict">' + esc(item.label) + "</span>" +
        '<span class="recent-time">' + esc(time) + "</span></span>" + ICONS.recheck + "</button></li>";
    }).join("");
  }

  function addRecent(data) {
    if (!data || !data.input_url) return;
    var entry = {
      url: data.input_url,
      key: verdictKey(data),
      label: (data.verdict && data.verdict.label) || "Not assessed",
      at: Date.now()
    };
    var items = readRecent().filter(function (item) { return item.url !== entry.url; });
    items.unshift(entry);
    writeRecent(items.slice(0, RECENT_LIMIT));
    renderRecent();
  }

  /* ---------- network ---------- */

  function handleApiError(err, requestId, retryUrl) {
    var code = (err && err.code) || "UNEXPECTED";
    var message = (err && err.message) || "Something went wrong while checking that link. Please try again.";
    if (FIELD_CODES.indexOf(code) !== -1) {
      showFieldError(message);
    } else {
      showRequestError(message, requestId, retryUrl);
    }
  }

  function runCheck(rawUrl) {
    if (loading) return;
    var url = String(rawUrl == null ? "" : rawUrl).trim();
    lastRequestUrl = url;
    if (!url) {
      showFieldError("Enter a link to check.");
      return;
    }

    clearFieldError();
    clearRequestError();
    setLoading(true);

    var controller = new AbortController();
    var timer = window.setTimeout(function () { controller.abort(); }, 25000);

    fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({ url: url }),
      signal: controller.signal
    }).then(function (response) {
      return response.json().catch(function () { return null; }).then(function (body) {
        return { response: response, body: body };
      });
    }).then(function (result) {
      window.clearTimeout(timer);
      setLoading(false);
      var body = result.body;
      if (!result.response.ok || !body || body.ok !== true || !body.data) {
        var err = (body && body.error) || {
          code: "UNEXPECTED",
          message: "Something went wrong while checking that link. Please try again in a moment."
        };
        var requestId = body && body.meta && body.meta.request_id;
        handleApiError(err, requestId, url);
        return;
      }
      showResult(body);
    }).catch(function (error) {
      window.clearTimeout(timer);
      setLoading(false);
      if (error && error.name === "AbortError") {
        showRequestError("The check took too long to answer. The final page was not opened. Please try again.", null, url);
      } else {
        showRequestError("We couldn\u2019t reach the checker. Check your connection and try again.", null, url);
      }
    });
  }

  function showResult(body) {
    var data = body.data;
    var meta = body.meta || {};
    resultRegion.innerHTML = renderResult(data, meta);
    resultRegion.setAttribute("aria-labelledby", "result-heading");
    resultRegion.hidden = false;
    addRecent(data);

    var key = verdictKey(data);
    announce("Result: " + (data.verdict ? data.verdict.label : "") + ". " + (data.verdict ? data.verdict.summary : ""));

    var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    try {
      resultRegion.focus({ preventScroll: true });
    } catch (err) {
      resultRegion.focus();
    }
    if (resultRegion.scrollIntoView) {
      resultRegion.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
    }

    if (key === "dangerous") {
      /* Nothing extra: dangerous results never contain a live link. */
    }
  }

  /* ---------- copy ---------- */

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }).catch(function () {
        return legacyCopy(text);
      });
    }
    return Promise.resolve(legacyCopy(text));
  }

  function legacyCopy(text) {
    try {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.top = "-1000px";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = document.execCommand("copy");
      document.body.removeChild(area);
      return ok;
    } catch (err) {
      return false;
    }
  }

  resultRegion.addEventListener("click", function (event) {
    var copyButton = event.target.closest(".copy-button");
    if (copyButton) {
      var text = copyButton.getAttribute("data-copy") || "";
      copyText(text).then(function (ok) {
        if (!ok) {
          announce("Couldn\u2019t copy automatically. Select the address and copy it manually.");
          return;
        }
        copyButton.classList.add("copied");
        copyButton.innerHTML = ICONS.check + " Copied";
        announce("Copied the defanged address to your clipboard.");
        window.setTimeout(function () {
          copyButton.classList.remove("copied");
          copyButton.innerHTML = ICONS.copy + " " + esc(copyButton.getAttribute("data-copy-label") || "Copy");
        }, 2000);
      });
      return;
    }

    var another = event.target.closest('[data-action="check-another"]');
    if (another) {
      var checker = document.getElementById("checker");
      if (checker && checker.scrollIntoView) {
        var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        checker.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
      }
      input.focus({ preventScroll: true });
      input.select();
    }
  });

  /* ---------- form + examples + recent ---------- */

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    runCheck(input.value);
  });

  input.addEventListener("input", function () {
    if (inputRow.classList.contains("has-error")) clearFieldError();
    if (!requestError.hidden) clearRequestError();
  });

  chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      var example = chip.getAttribute("data-example") || "";
      input.value = example;
      runCheck(example);
    });
  });

  clearRecentButton.addEventListener("click", function () {
    try { window.sessionStorage.removeItem(RECENT_KEY); } catch (err) { /* ignore */ }
    renderRecent();
    announce("Recent checks cleared.");
    input.focus();
  });

  recentList.addEventListener("click", function (event) {
    var item = event.target.closest(".recent-item");
    if (!item || loading) return;
    var url = item.getAttribute("data-url") || "";
    input.value = url;
    runCheck(url);
  });

  /* ---------- theme ---------- */

  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  }

  function syncThemeButton() {
    var dark = currentTheme() === "dark";
    var label = dark ? "Switch to light mode" : "Switch to dark mode";
    themeToggle.setAttribute("aria-label", label);
    themeToggle.setAttribute("title", label);
    themeToggle.setAttribute("aria-pressed", dark ? "true" : "false");
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", dark ? "#0b1918" : "#edf3f0");
  }

  themeToggle.addEventListener("click", function () {
    var next = currentTheme() === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { window.localStorage.setItem(THEME_KEY, next); } catch (err) { /* ignore */ }
    syncThemeButton();
    announce(next === "dark" ? "Dark mode on." : "Light mode on.");
  });

  if (window.matchMedia) {
    var media = window.matchMedia("(prefers-color-scheme: dark)");
    var onSchemeChange = function (event) {
      var saved = null;
      try { saved = window.localStorage.getItem(THEME_KEY); } catch (err) { /* ignore */ }
      if (!saved) {
        document.documentElement.setAttribute("data-theme", event.matches ? "dark" : "light");
        syncThemeButton();
      }
    };
    if (media.addEventListener) media.addEventListener("change", onSchemeChange);
    else if (media.addListener) media.addListener(onSchemeChange);
  }

  /* ---------- init ---------- */

  syncThemeButton();
  renderRecent();

  if (dateNote) {
    dateNote.textContent = new Date().getFullYear();
  }
})();
