/* Read-only, user-triggered active-tab email extractor for Signet.
 *
 * Executed exclusively via chrome.scripting.executeScript on explicit user
 * click. Never modifies the page DOM, never follows links, and never sends
 * network requests. Aligns Gmail and Outlook Web message selection with
 * inmail.js by extracting the active/latest visible message body so the
 * popup and in-mail bar produce identical verdicts on multi-message threads.
 */
(() => {
  "use strict";

  const MAX_SUBJECT_CHARS = 500;
  const MAX_BODY_CHARS = 180000;

  const GMAIL_SUBJECT_SELECTORS = [
    "h2.hP",
    "[data-thread-perm-id] h2",
    "div.ha h2"
  ];

  const GMAIL_BODY_SELECTORS = [
    ".a3s.aiL",
    ".a3s",
    ".ii.gt"
  ];

  const OUTLOOK_SUBJECT_SELECTORS = [
    "[role='main'] [role='heading'][aria-level='2']",
    "[role='main'] [role='heading'][aria-level='1']",
    "[data-app-section='ConversationContainer'] [role='heading']",
    "[aria-label='Reading Pane'] [role='heading']",
    "[aria-label='Reading pane'] [role='heading']",
    "[data-app-section='ConversationContainer'] span[title]",
    ".allowTextSelection[role='heading']",
    ".ReadingPaneContent [role='heading']",
    ".ReadingPaneContent span[title]",
    "[role='main'] span[title]"
  ];

  const OUTLOOK_BODY_SELECTORS = [
    "[aria-label='Message body']",
    "[id^='UniqueMessageBody']",
    "[data-app-section='ConversationContainer'] [role='document']",
    "[aria-label='Reading Pane'] [role='document']",
    "[aria-label='Reading pane'] [role='document']",
    ".ReadingPaneContent [role='document']",
    "[role='main'] [role='document']",
    ".ReadingPaneContent"
  ];

  function normaliseText(raw) {
    if (typeof raw !== "string") {
      return "";
    }
    return raw
      .replace(/\r\n/g, "\n")
      .replace(/\r/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }

  function normaliseSubject(raw) {
    if (typeof raw !== "string") {
      return "";
    }
    return raw.replace(/[\r\n\u2028\u2029]+/g, " ").replace(/\s{2,}/g, " ").trim();
  }

  function isVisible(el) {
    if (!el || typeof el.getBoundingClientRect !== "function") {
      return false;
    }
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden") {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function firstVisibleText(selectors) {
    for (const selector of selectors) {
      const nodes = document.querySelectorAll(selector);
      for (const node of nodes) {
        if (!isVisible(node)) {
          continue;
        }
        const text = normaliseText(node.innerText || node.textContent || "");
        if (text) {
          return text;
        }
      }
    }
    return "";
  }

  function lastVisibleElementWithText(selectors) {
    for (const selector of selectors) {
      const nodes = document.querySelectorAll(selector);
      let candidate = null;
      for (const node of nodes) {
        if (!isVisible(node)) {
          continue;
        }
        if (candidate && candidate.contains(node)) {
          continue;
        }
        const text = normaliseText(node.innerText || "");
        if (text) {
          candidate = node;
        }
      }
      if (candidate) {
        return candidate;
      }
    }
    return null;
  }

  const EMAIL_IN_TEXT_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}/;

  function parseSenderText(rawText) {
    const clean = normaliseSubject(rawText || "");
    if (!clean) {
      return { sender_display: "", sender_email: "" };
    }
    const emailMatch = clean.match(EMAIL_IN_TEXT_RE);
    if (!emailMatch) {
      return { sender_display: clean.slice(0, 200), sender_email: "" };
    }
    const email = emailMatch[0].trim().slice(0, 254);
    let display = clean
      .replace(emailMatch[0], "")
      .replace(/[<>()\[\]]+/g, " ")
      .replace(/^\s*(?:from\s*:|sender\s*:)\s*/i, "")
      .replace(/\s{2,}/g, " ")
      .trim();
    if (display.toLowerCase() === email.toLowerCase()) {
      display = "";
    }
    return {
      sender_display: display.slice(0, 200),
      sender_email: email
    };
  }

  function extractGmailSender(bodyEl) {
    const scope =
      (bodyEl && typeof bodyEl.closest === "function"
        ? bodyEl.closest(".gs, .adn, .h7, [data-message-id]")
        : null) || document;
    const nodes = scope.querySelectorAll(".gD[email], span[email].gD, .gD");
    let chosen = null;
    for (const node of nodes) {
      if (isVisible(node)) {
        chosen = node;
      }
    }
    if (!chosen) {
      return { sender_display: "", sender_email: "" };
    }
    const attrEmail = normaliseSubject(chosen.getAttribute("email") || "");
    const attrName = normaliseSubject(chosen.getAttribute("name") || "");
    if (attrEmail) {
      const display = attrName || normaliseSubject(chosen.textContent || "");
      return {
        sender_display:
          display.toLowerCase() === attrEmail.toLowerCase() ? "" : display.slice(0, 200),
        sender_email: attrEmail.slice(0, 254)
      };
    }
    return parseSenderText(chosen.textContent || chosen.getAttribute("title") || "");
  }

  const OUTLOOK_PANE_BOUNDARY_SELECTOR =
    "[data-app-section='ConversationContainer'], [aria-label='Reading Pane'], [aria-label='Reading pane'], .ReadingPaneContent, [role='main']";

  const OUTLOOK_STRUCTURAL_ITEM_SELECTOR =
    "[data-app-section='ItemPart'], [data-item-id], [data-message-id], .wide-content-host, [role='listitem'], [data-convid]";

  const OUTLOOK_MESSAGE_CONTAINER_SELECTOR =
    "[data-app-section='ItemPart'], [data-item-id], [data-message-id], .wide-content-host, [role='listitem'], [data-convid], [aria-label*='Message']";

  const OUTLOOK_ITEM_WRAPPER_SELECTOR = OUTLOOK_MESSAGE_CONTAINER_SELECTOR;

  const OUTLOOK_NON_ITEM_ARIA_RE =
    /\bmessage\s+(?:body|header|headers|actions|toolbar|list|contents?|pane)\b/i;

  const OUTLOOK_COLLAPSED_MARKER_RE = /collapsed/i;

  const OUTLOOK_BODY_MARKER_SELECTOR =
    "[aria-label='Message body'], [id^='UniqueMessageBody'], [role='document']";

  const OUTLOOK_SPECIFIC_SENDER_SELECTORS = [
    "[data-testid='SenderPersona']",
    "[aria-label^='From:']",
    "[aria-label*='From:']",
    "[class*='From'] span[title*='@']",
    "[class*='from'] span[title*='@']",
    ".OZZZK",
    ".sender"
  ];

  const OUTLOOK_FALLBACK_SENDER_SELECTORS = [
    "span[title*='@']",
    "button[aria-label*='@']"
  ];

  const DOM_POS_FOLLOWING =
    typeof Node !== "undefined" && typeof Node.DOCUMENT_POSITION_FOLLOWING === "number"
      ? Node.DOCUMENT_POSITION_FOLLOWING
      : 4;

  function precedesInDocument(a, b) {
    if (!a || !b || a === b || typeof a.compareDocumentPosition !== "function") {
      return false;
    }
    return (a.compareDocumentPosition(b) & DOM_POS_FOLLOWING) !== 0;
  }

  function isOutlookItemWrapper(el) {
    if (!el || typeof el.matches !== "function") {
      return false;
    }
    if (el.matches(OUTLOOK_STRUCTURAL_ITEM_SELECTOR)) {
      return true;
    }
    if (!el.matches("[aria-label*='Message']")) {
      return false;
    }
    const label = normaliseSubject(el.getAttribute("aria-label") || "");
    return !OUTLOOK_NON_ITEM_ARIA_RE.test(label);
  }

  function isCollapsedOutlookNode(el) {
    if (!el || typeof el.getAttribute !== "function") {
      return false;
    }
    if (el.getAttribute("aria-expanded") === "false") {
      return true;
    }
    const cls = el.getAttribute("class") || "";
    const testId = el.getAttribute("data-testid") || "";
    const aria = el.getAttribute("aria-label") || "";
    return (
      OUTLOOK_COLLAPSED_MARKER_RE.test(cls) ||
      OUTLOOK_COLLAPSED_MARKER_RE.test(testId) ||
      OUTLOOK_COLLAPSED_MARKER_RE.test(aria)
    );
  }

  function findClosestOutlookContainer(startEl, paneBoundary) {
    let cur = startEl;
    while (cur && cur !== paneBoundary && cur !== document.body && cur !== document.documentElement) {
      if (isOutlookItemWrapper(cur)) {
        return cur;
      }
      cur = cur.parentElement;
    }
    return null;
  }

  function findDirectChildUnder(node, ancestor) {
    if (!node || !ancestor || node === ancestor) {
      return null;
    }
    let cur = node;
    while (cur && cur.parentElement && cur.parentElement !== ancestor) {
      cur = cur.parentElement;
    }
    return cur && cur.parentElement === ancestor ? cur : null;
  }

  function isOtherOutlookBody(candidate, bodyEl) {
    if (!candidate || candidate === bodyEl) {
      return false;
    }
    if (bodyEl && (bodyEl.contains(candidate) || candidate.contains(bodyEl))) {
      return false;
    }
    return true;
  }

  function listOtherOutlookBodies(scope, bodyEl) {
    if (!scope || typeof scope.querySelectorAll !== "function") {
      return [];
    }
    const found = [];
    const nodes = scope.querySelectorAll(OUTLOOK_BODY_MARKER_SELECTOR);
    for (const candidate of nodes) {
      if (!isOtherOutlookBody(candidate, bodyEl)) {
        continue;
      }
      const isExplicitBody =
        typeof candidate.matches === "function" &&
        candidate.matches("[aria-label='Message body'], [id^='UniqueMessageBody']");
      if (isExplicitBody || isVisible(candidate)) {
        found.push(candidate);
      }
    }
    return found;
  }

  function parseOutlookSenderNode(node) {
    const raw =
      node.innerText ||
      node.textContent ||
      node.getAttribute("aria-label") ||
      node.getAttribute("title") ||
      "";
    if (!EMAIL_IN_TEXT_RE.test(raw)) {
      const titleVal = node.getAttribute("title") || "";
      const ariaVal = node.getAttribute("aria-label") || "";
      const attrVal = EMAIL_IN_TEXT_RE.test(titleVal)
        ? titleVal
        : EMAIL_IN_TEXT_RE.test(ariaVal)
          ? ariaVal
          : "";
      if (attrVal) {
        const combined =
          raw && raw !== attrVal && !attrVal.includes(raw) ? `${raw} <${attrVal}>` : attrVal;
        const parsed = parseSenderText(combined);
        if (parsed.sender_email) {
          return parsed;
        }
      }
      return null;
    }
    const parsed = parseSenderText(raw);
    return parsed.sender_email ? parsed : null;
  }

  function isInsideSiblingOutlookItem(senderNode, bodyEl, boundary) {
    if (!senderNode || !bodyEl) {
      return false;
    }
    if (isCollapsedOutlookNode(senderNode)) {
      return true;
    }
    let cur = senderNode.parentElement;
    while (cur && cur !== boundary && cur !== document.body && cur !== document.documentElement) {
      if (cur.contains(bodyEl)) {
        return false;
      }
      if (isOutlookItemWrapper(cur) || isCollapsedOutlookNode(cur)) {
        return true;
      }
      cur = cur.parentElement;
    }
    return false;
  }

  function findOutlookSenderInContainer(scope, bodyEl, options) {
    const opts = options || {};
    const prevOtherBody = opts.prevOtherBody || null;
    const boundary = opts.boundary || null;
    const preferLastForSpecific = Boolean(opts.preferLastForSpecific);
    const requirePreceding = Boolean(opts.requirePreceding);
    const allowFallbackSelectors = opts.allowFallbackSelectors !== false;
    const rejectAmbiguousMultiple = Boolean(opts.rejectAmbiguousMultiple);

    const searchSelectors = (selectors, pickLast) => {
      if (rejectAmbiguousMultiple) {
        let uniqueMatch = null;
        let uniqueEmailKey = "";
        for (const selector of selectors) {
          const nodes = scope.querySelectorAll(selector);
          for (const node of nodes) {
            if (!isVisible(node) || (bodyEl && bodyEl.contains(node))) {
              continue;
            }
            if (boundary && isInsideSiblingOutlookItem(node, bodyEl, boundary)) {
              continue;
            }
            if (prevOtherBody && !precedesInDocument(prevOtherBody, node)) {
              continue;
            }
            const isBeforeBody = !bodyEl || precedesInDocument(node, bodyEl);
            if (requirePreceding && !isBeforeBody) {
              continue;
            }
            const parsed = parseOutlookSenderNode(node);
            if (!parsed) {
              continue;
            }
            const emailKey = parsed.sender_email.toLowerCase();
            if (!uniqueEmailKey) {
              uniqueEmailKey = emailKey;
              uniqueMatch = parsed;
            } else if (uniqueEmailKey !== emailKey) {
              return null;
            }
          }
        }
        return uniqueMatch;
      }

      for (const selector of selectors) {
        const nodes = scope.querySelectorAll(selector);
        let fallbackMatch = null;
        let lastPrecedingMatch = null;
        for (const node of nodes) {
          if (!isVisible(node) || (bodyEl && bodyEl.contains(node))) {
            continue;
          }
          if (boundary && isInsideSiblingOutlookItem(node, bodyEl, boundary)) {
            continue;
          }
          if (prevOtherBody && !precedesInDocument(prevOtherBody, node)) {
            continue;
          }
          const isBeforeBody = !bodyEl || precedesInDocument(node, bodyEl);
          if (requirePreceding && !isBeforeBody) {
            continue;
          }
          const parsed = parseOutlookSenderNode(node);
          if (!parsed) {
            continue;
          }
          if (isBeforeBody) {
            if (!pickLast) {
              return parsed;
            }
            lastPrecedingMatch = parsed;
          } else if (!fallbackMatch) {
            fallbackMatch = parsed;
          }
        }
        if (lastPrecedingMatch) {
          return lastPrecedingMatch;
        }
        if (fallbackMatch) {
          return fallbackMatch;
        }
      }
      return null;
    };

    const specific = searchSelectors(OUTLOOK_SPECIFIC_SENDER_SELECTORS, preferLastForSpecific);
    if (specific) {
      return specific;
    }
    if (!allowFallbackSelectors) {
      return null;
    }
    return searchSelectors(OUTLOOK_FALLBACK_SENDER_SELECTORS, false);
  }

  function extractOutlookSender(bodyEl) {
    const empty = { sender_display: "", sender_email: "" };
    if (!bodyEl) {
      return empty;
    }
    const parentEl = bodyEl.parentElement || null;
    const boundaryStart =
      parentEl && typeof parentEl.closest === "function" ? parentEl : bodyEl;
    const paneBoundary =
      (typeof boundaryStart.closest === "function"
        ? boundaryStart.closest(OUTLOOK_PANE_BOUNDARY_SELECTOR)
        : null) || document.querySelector("[role='main']");

    // 1. Check nearest enclosing Outlook message container first.
    const closestMsg = findClosestOutlookContainer(parentEl, paneBoundary);
    if (
      closestMsg &&
      closestMsg !== paneBoundary &&
      closestMsg !== document.body &&
      closestMsg !== document.documentElement &&
      (!paneBoundary || paneBoundary.contains(closestMsg)) &&
      listOtherOutlookBodies(closestMsg, bodyEl).length === 0
    ) {
      const directFound = findOutlookSenderInContainer(closestMsg, bodyEl, {
        boundary: closestMsg,
        preferLastForSpecific: true,
        requirePreceding: false,
        allowFallbackSelectors: true,
        rejectAmbiguousMultiple: false
      });
      if (directFound) {
        return directFound;
      }
    }

    // 2. Walk up ancestor-by-ancestor from bodyEl to find its enclosing single-message wrapper.
    let boundedEmpty = false;
    let cur = parentEl;
    while (cur && cur !== paneBoundary && cur !== document.body && cur !== document.documentElement) {
      if (listOtherOutlookBodies(cur, bodyEl).length > 0) {
        break;
      }
      const found = findOutlookSenderInContainer(cur, bodyEl, {
        boundary: cur,
        preferLastForSpecific: true,
        requirePreceding: false,
        allowFallbackSelectors: true,
        rejectAmbiguousMultiple: false
      });
      if (found) {
        return found;
      }
      if (isOutlookItemWrapper(cur)) {
        boundedEmpty = true;
        break;
      }
      cur = cur.parentElement;
    }

    if (boundedEmpty || !paneBoundary) {
      return empty;
    }

    // 3. Flat reading-pane fallback: never reach across sibling message blocks,
    //    never bind bare fallback email spans at pane level, and refuse ambiguous
    //    multi-persona flat panes when bodyEl has no enclosing sender.
    const bodyBranch = findDirectChildUnder(bodyEl, paneBoundary);
    if (bodyBranch && bodyBranch !== bodyEl) {
      return empty;
    }

    const otherBodies = listOtherOutlookBodies(paneBoundary, bodyEl);
    let prevOtherBody = null;
    for (const other of otherBodies) {
      if (precedesInDocument(other, bodyEl)) {
        prevOtherBody = other;
      }
    }
    const fallbackFound = findOutlookSenderInContainer(paneBoundary, bodyEl, {
      prevOtherBody,
      boundary: paneBoundary,
      preferLastForSpecific: true,
      requirePreceding: true,
      allowFallbackSelectors: false,
      rejectAmbiguousMultiple: true
    });
    return fallbackFound || empty;
  }

  function extractGmail() {
    const bodyEl = lastVisibleElementWithText(GMAIL_BODY_SELECTORS);
    if (!bodyEl) {
      return null;
    }
    const body = normaliseText(bodyEl.innerText || "");
    if (!body) {
      return null;
    }
    const subject = firstVisibleText(GMAIL_SUBJECT_SELECTORS);
    const sender = extractGmailSender(bodyEl);
    return {
      source: "gmail",
      source_client: "gmail",
      subject,
      body_text: body,
      sender_display: sender.sender_display,
      sender_email: sender.sender_email
    };
  }

  function extractOutlookWeb() {
    const bodyEl = lastVisibleElementWithText(OUTLOOK_BODY_SELECTORS);
    if (!bodyEl) {
      return null;
    }
    const body = normaliseText(bodyEl.innerText || "");
    if (!body) {
      return null;
    }
    const subject = firstVisibleText(OUTLOOK_SUBJECT_SELECTORS);
    const sender = extractOutlookSender(bodyEl);
    return {
      source: "outlook_web",
      source_client: "outlook_web",
      subject,
      body_text: body,
      sender_display: sender.sender_display,
      sender_email: sender.sender_email
    };
  }

  function extractGenericFallback() {
    const selection = window.getSelection ? normaliseText(String(window.getSelection())) : "";
    const pageTitle = normaliseSubject(document.title || "");
    if (selection) {
      return {
        source: "selection",
        source_client: "selection",
        subject: pageTitle,
        body_text: selection
      };
    }
    const bodyText = document.body ? normaliseText(document.body.innerText || "") : "";
    return {
      source: "generic",
      source_client: "generic",
      subject: pageTitle,
      body_text: bodyText
    };
  }

  function extractEmail() {
    const host = (window.location && window.location.hostname ? window.location.hostname : "").toLowerCase();
    const isGmailHost = host === "mail.google.com";
    const isOutlookHost =
      host.endsWith(".outlook.com") ||
      host === "outlook.live.com" ||
      host === "outlook.office.com" ||
      host === "outlook.office365.com" ||
      host === "outlook.cloud.microsoft";

    let raw = null;
    if (isGmailHost || (!isOutlookHost && document.querySelector("h2.hP, .a3s.aiL, .a3s, .ii.gt"))) {
      raw = extractGmail();
    }
    if (
      !raw &&
      (isOutlookHost ||
        document.querySelector("[aria-label='Message body'], [id^='UniqueMessageBody'], .ReadingPaneContent"))
    ) {
      raw = extractOutlookWeb();
    }
    if (!raw) {
      raw = extractGenericFallback();
    }

    let subject = normaliseSubject(raw.subject || "");
    let bodyText = normaliseText(raw.body_text || "");
    let truncated = false;

    if (subject.length > MAX_SUBJECT_CHARS) {
      subject = subject.slice(0, MAX_SUBJECT_CHARS).trim();
      truncated = true;
    }
    if (bodyText.length > MAX_BODY_CHARS) {
      bodyText = bodyText.slice(0, MAX_BODY_CHARS).trim();
      truncated = true;
    }

    return {
      source: raw.source,
      source_client: raw.source_client,
      subject,
      body_text: bodyText,
      sender_display: normaliseSubject(raw.sender_display || "").slice(0, 200),
      sender_email: normaliseSubject(raw.sender_email || "").slice(0, 254),
      truncated
    };
  }

  return extractEmail();
})();
