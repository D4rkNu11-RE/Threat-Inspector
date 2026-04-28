(function () {
  const STORAGE_KEY = "scanResult";

  function byId(id) {
    return document.getElementById(id);
  }

  function setMessage(id, message, isError) {
    const element = byId(id);
    if (!element) {
      return;
    }

    element.textContent = message || "";
    element.style.color = isError ? "#ff8b8b" : "#9fd3ff";
  }

  function setLoading(button, loadingText) {
    if (!button) {
      return function noop() {};
    }

    const originalText = button.textContent;
    button.disabled = true;
    button.textContent = loadingText;

    return function restore() {
      button.disabled = false;
      button.textContent = originalText;
    };
  }

  function saveResult(result) {
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(result));
  }

  function loadResult() {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return null;
    }

    try {
      return JSON.parse(raw);
    } catch (error) {
      sessionStorage.removeItem(STORAGE_KEY);
      return null;
    }
  }

  function showSection(section) {
    const urlSection = byId("url-section");
    const emailSection = byId("email-section");
    const tabs = document.querySelectorAll(".tab");

    tabs.forEach((tab) => tab.classList.remove("active"));

    if (section === "url") {
      urlSection.classList.add("active");
      emailSection.classList.remove("active");
      tabs[0].classList.add("active");
    } else {
      emailSection.classList.add("active");
      urlSection.classList.remove("active");
      tabs[1].classList.add("active");
    }
  }

  function isValidIPv4(value) {
    const ipV4Pattern = /^(?:\d{1,3}\.){3}\d{1,3}$/;
    if (!ipV4Pattern.test(value)) {
      return false;
    }

    return value.split(".").every((octet) => {
      const parsed = Number(octet);
      return !Number.isNaN(parsed) && parsed >= 0 && parsed <= 255;
    });
  }

  function isValidDomainName(hostname) {
    const normalized = String(hostname || "").trim().replace(/\.+$/, "").toLowerCase();
    if (!normalized || normalized.length > 253 || !normalized.includes(".")) {
      return false;
    }

    const labels = normalized.split(".");
    const labelPattern = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/i;
    if (labels.some((label) => !labelPattern.test(label))) {
      return false;
    }

    return !/^\d+$/.test(labels[labels.length - 1]);
  }

  function validateTarget(value) {
    const trimmed = String(value || "").trim();
    if (!trimmed) {
      throw new Error("Enter a URL, domain, or IP address before scanning.");
    }
    if (/[<>{}]/.test(trimmed)) {
      throw new Error("Invalid characters detected in the URL, domain, or IP input.");
    }
    if (/\s/.test(trimmed)) {
      throw new Error("Spaces are not allowed. Enter a valid URL, domain, or IP address.");
    }

    if (isValidIPv4(trimmed)) {
      return trimmed;
    }

    try {
      const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
      const parsed = new URL(candidate);
      const hostname = (parsed.hostname || "").replace(/\.+$/, "").toLowerCase();

      if (isValidIPv4(hostname)) {
        return trimmed;
      }

      if (!isValidDomainName(hostname)) {
        throw new Error("Enter a valid URL, domain, or IP address.");
      }

      if (!/^https?:\/\//i.test(trimmed)) {
        const isBareDomain =
          (parsed.pathname === "" || parsed.pathname === "/") &&
          !parsed.search &&
          !parsed.hash &&
          hostname === trimmed.replace(/\.+$/, "").toLowerCase();

        if (isBareDomain) {
          return trimmed;
        }
      }

      if (parsed.port && (Number(parsed.port) < 1 || Number(parsed.port) > 65535)) {
        throw new Error("Enter a valid URL, domain, or IP address.");
      }

      return trimmed;
    } catch (error) {
      if (error instanceof Error) {
        if (error.message === "Invalid URL") {
          throw new Error("Enter a valid URL, domain, or IP address.");
        }
        throw error;
      }
      throw new Error("Enter a valid URL, domain, or IP address.");
    }
  }

  function bindDashboardEvents() {
    const urlTab = byId("urlTab");
    const fileTab = byId("fileTab");
    const targetInput = byId("targetInput");
    const scanTargetButton = byId("scanTargetButton");
    const scanFileButton = byId("scanFileButton");

    if (urlTab) {
      urlTab.addEventListener("click", function () {
        showSection("url");
      });
    }

    if (fileTab) {
      fileTab.addEventListener("click", function () {
        showSection("email");
      });
    }

    if (scanTargetButton) {
      scanTargetButton.addEventListener("click", startUrlAnalysis);
    }

    if (scanFileButton) {
      scanFileButton.addEventListener("click", startFileAnalysis);
    }

    if (targetInput) {
      targetInput.addEventListener("keydown", function (event) {
        if (event.key === "Enter") {
          event.preventDefault();
          startUrlAnalysis();
        }
      });
    }
  }

  function resetDashboardState() {
    const targetInput = byId("targetInput");
    const fileInput = byId("fileUpload");
    const scanTargetButton = byId("scanTargetButton");
    const scanFileButton = byId("scanFileButton");

    if (targetInput) {
      targetInput.value = "";
    }

    if (fileInput) {
      fileInput.value = "";
    }

    setMessage("urlMessage", "", false);
    setMessage("fileMessage", "", false);

    if (scanTargetButton) {
      scanTargetButton.disabled = false;
      scanTargetButton.textContent = "Scan URL, Domain, or IP";
    }

    if (scanFileButton) {
      scanFileButton.disabled = false;
      scanFileButton.textContent = "Start Analysis";
    }

    showSection("url");
  }

  function validateFile(file) {
    if (!file) {
      throw new Error("Choose a .txt, .pdf, or .eml file before analysis.");
    }

    const allowedExtensions = [".txt", ".pdf", ".eml"];
    const lowerName = file.name.toLowerCase();
    const extension = allowedExtensions.find((item) => lowerName.endsWith(item));

    if (!extension) {
      throw new Error("Only .txt, .pdf, and .eml files are allowed.");
    }

    const parts = lowerName.split(".");
    if (parts.length > 2) {
      const penultimate = parts[parts.length - 2];
      const suspicious = ["txt", "pdf", "eml", "exe", "js", "bat", "cmd", "jar", "msi", "ps1", "html", "php"];
      if (suspicious.includes(penultimate)) {
        throw new Error("Double extensions are not allowed.");
      }
    }

    return file;
  }

  async function startUrlAnalysis() {
    const input = byId("targetInput");
    const button = document.querySelector("#url-section .action-btn");

    try {
      const target = validateTarget(input.value);
      setMessage("urlMessage", "Scanning with VirusTotal...", false);
      const restore = setLoading(button, "Scanning...");

      const response = await fetch("/api/analyze-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target })
      });

      const payload = await response.json();
      restore();

      if (!response.ok) {
        throw new Error(payload.error || "Unable to analyze the URL, domain, or IP.");
      }

      saveResult(payload);
      window.location.href = "result.html";
    } catch (error) {
      setMessage("urlMessage", error.message, true);
      if (button) {
        button.disabled = false;
        button.textContent = "Scan URL, Domain, or IP";
      }
    }
  }

  async function startFileAnalysis() {
    const fileInput = byId("fileUpload");
    const button = document.querySelector("#email-section .action-btn");

    try {
      const file = validateFile(fileInput.files[0]);
      setMessage("fileMessage", "Analyzing uploaded file...", false);
      const restore = setLoading(button, "Analyzing...");

      const formData = new FormData();
      formData.append("file", file);

      const response = await fetch("/api/analyze-file", {
        method: "POST",
        body: formData
      });

      const payload = await response.json();
      restore();

      if (!response.ok) {
        throw new Error(payload.error || "Unable to analyze the uploaded file.");
      }

      saveResult(payload);
      window.location.href = "result.html";
    } catch (error) {
      setMessage("fileMessage", error.message, true);
      if (button) {
        button.disabled = false;
        button.textContent = "Start Analysis";
      }
    }
  }

  function renderResult() {
    const result = loadResult();
    if (!result) {
      return;
    }

    const labelEl = byId("resultLabel");
    const scoreEl = byId("resultScore");
    const scoreCaptionEl = byId("scoreCaption");
    const summaryEl = byId("resultSummary");
    const targetEl = byId("resultTarget");
    const reasonsEl = byId("resultReasons");
    const sourceEl = byId("resultSource");
    const scoreCircleEl = byId("scoreCircle");
    const displayState = getDisplayState(result);
    const visualState = getVisualState(result, displayState);
    const engine = getResultEngine(result);

    labelEl.textContent = displayState.text;
    labelEl.className = `clean-status status-${displayState.statusClass}`;
    scoreEl.textContent = `${visualState.score}%`;
    if (scoreCaptionEl) {
      scoreCaptionEl.textContent = visualState.caption;
    }
    if (sourceEl) {
      sourceEl.textContent = `Source: ${engine}`;
    }
    summaryEl.textContent = `${result.explanation} ${visualState.summaryText}`;
    targetEl.textContent = `Target: ${result.target || "Unknown"}`;
    reasonsEl.textContent = "";

    (result.reasons || []).forEach((reason) => {
      const item = document.createElement("li");
      item.textContent = reason;
      reasonsEl.appendChild(item);
    });

    const score = visualState.circleFill;
    const theme = getScoreTheme(score, displayState.statusClass);
    labelEl.style.color = theme.text;
    scoreEl.style.color = theme.text;
    scoreCircleEl.style.background = `conic-gradient(${theme.primary} 0%, ${theme.accent} ${score}%, ${theme.track} ${score}%, ${theme.track} 100%)`;
    scoreCircleEl.style.boxShadow = `0 0 0 10px rgba(255, 255, 255, 0.02), 0 0 30px ${theme.glow}`;
  }

  function getDisplayState(result) {
    const type = String((result && result.type) || "").toLowerCase();
    const label = String((result && result.label) || "safe").toLowerCase();
    const isNetworkTarget = type === "url" || type === "ip" || type === "domain";

    if (!isNetworkTarget) {
      return {
        text: label.toUpperCase(),
        statusClass: label
      };
    }

    if (label === "phishing") {
      return {
        text: "MALICIOUS",
        statusClass: "malicious"
      };
    }

    if (label === "spam") {
      return {
        text: "SUSPICIOUS",
        statusClass: "suspicious"
      };
    }

    return {
      text: "SAFE",
      statusClass: "safe"
    };
  }

  function getVisualState(result, displayState) {
    const rawScore = Math.max(0, Math.min(100, Number((result && result.score) || 0)));
    const status = displayState.statusClass;

    if (status === "safe") {
      return {
        score: rawScore,
        circleFill: rawScore,
        caption: "Safety Score",
        summaryText: `Confidence: ${getConfidenceLabel(rawScore)}.`
      };
    }

    return {
      score: rawScore,
      circleFill: rawScore,
      caption: status === "suspicious" ? "Risk Score" : "Threat Score",
      summaryText: `Severity: ${getSeverityLabel(rawScore).toUpperCase()}.`
    };
  }

  function getResultEngine(result) {
    return String((((result || {}).details || {}).engine) || "Unknown");
  }

  function getSeverityLabel(score) {
    const normalized = Math.max(0, Math.min(100, Number(score || 0)));
    if (normalized >= 80) {
      return "critical";
    }
    if (normalized >= 60) {
      return "high";
    }
    if (normalized >= 35) {
      return "medium";
    }
    return "low";
  }

  function getConfidenceLabel(score) {
    const normalized = Math.max(0, Math.min(100, Number(score || 0)));
    if (normalized >= 85) {
      return "high";
    }
    if (normalized >= 65) {
      return "medium";
    }
    return "low";
  }

  function getScoreTheme(score, statusClass) {
    const normalized = Math.max(0, Math.min(100, Number(score || 0)));

    if (statusClass === "safe") {
      return {
        primary: "#00d97e",
        accent: "#53ffbf",
        track: "#173628",
        glow: "rgba(0, 217, 126, 0.28)",
        text: "#53ffbf"
      };
    }

    if (normalized >= 80 || statusClass === "malicious") {
      return {
        primary: "#ff4d4f",
        accent: "#ff8a65",
        track: "#3b1d24",
        glow: "rgba(255, 77, 79, 0.35)",
        text: "#ff8c8e"
      };
    }

    if (normalized >= 60) {
      return {
        primary: "#ff7a45",
        accent: "#ffb347",
        track: "#3c2718",
        glow: "rgba(255, 140, 66, 0.30)",
        text: "#ffaf78"
      };
    }

    if (normalized >= 30) {
      return {
        primary: "#ffd166",
        accent: "#ffe08a",
        track: "#3a3321",
        glow: "rgba(255, 209, 102, 0.28)",
        text: "#ffe08a"
      };
    }

    return {
      primary: "#ffd166",
      accent: "#ffe08a",
      track: "#3a3321",
      glow: "rgba(255, 209, 102, 0.28)",
      text: "#ffe08a"
    };
  }

  function downloadReport() {
    const result = loadResult();
    if (!result) {
      return;
    }

    const blob = new Blob([JSON.stringify(result, null, 2)], {
      type: "application/json"
    });

    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `scan-report-${Date.now()}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindDashboardEvents();

    if (byId("targetInput") || byId("fileUpload")) {
      resetDashboardState();
    }

    const downloadButton = byId("downloadReportButton");
    if (downloadButton) {
      downloadButton.addEventListener("click", downloadReport);
    }

    if (window.location.pathname.endsWith("result.html")) {
      renderResult();
    }
  });

  window.addEventListener("pageshow", function () {
    if (byId("targetInput") || byId("fileUpload")) {
      resetDashboardState();
    }
  });
})();
