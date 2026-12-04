if (document.body.dataset.protected === "true") {
  const remaining = Date.parse(document.body.dataset.sessionExpires) - Date.now();
  const endSession = () => {
    document.body.hidden = true;
    window.location.replace("/signed-out?reason=expired");
  };
  if (!Number.isFinite(remaining) || remaining <= 0) endSession();
  else window.setTimeout(endSession, remaining);

  // Conceal cached/background content until the server rechecks the session.
  window.addEventListener("pagehide", () => { document.body.hidden = true; });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) window.location.reload();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) document.body.hidden = true;
    else if (document.body.hidden) window.location.reload();
  });
}

// Progressive verification/hydration of authenticated fleet hierarchy JSON APIs.
const fleetRoot = document.querySelector('[data-fleet-console="true"]');
if (fleetRoot) {
  const ds = fleetRoot.dataset;
  const setStatus = (attr, state, text) => {
    const el = fleetRoot.querySelector(`[data-api-${attr}-state]`);
    if (!el) return;
    el.setAttribute(`data-api-${attr}-state`, state);
    el.textContent = text;
  };

  const params = new URLSearchParams();
  if (ds.scope) params.set("scope", ds.scope);
  if (ds.groupId) params.set("group_id", ds.groupId);
  if (ds.networkSegmentId) params.set("network_segment_id", ds.networkSegmentId);
  if (ds.deviceId) params.set("device_id", ds.deviceId);
  if (ds.componentType) params.set("component_type", ds.componentType);
  if (ds.limit) params.set("limit", ds.limit);
  if (ds.after) params.set("after", ds.after);

  const diagParams = new URLSearchParams();
  if (ds.scope) diagParams.set("scope", ds.scope);
  if (ds.groupId) diagParams.set("group_id", ds.groupId);
  if (ds.networkSegmentId) diagParams.set("network_segment_id", ds.networkSegmentId);
  if (ds.deviceId) diagParams.set("device_id", ds.deviceId);
  if (ds.limit) diagParams.set("limit", ds.limit);
  if (ds.diagAfter) diagParams.set("after", ds.diagAfter);

  const syncDevices = async () => {
    try {
      const devRes = await fetch(`/console/api/fleet/devices?${params.toString()}`, {
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!devRes.ok) {
        setStatus("devices", `http-${devRes.status}`, `GET /console/api/fleet/devices -> HTTP ${devRes.status}`);
      } else {
        const devData = await devRes.json();
        const emptyLabel = devData.empty_group ? " (empty group)" : "";
        setStatus("devices", "ok", `GET /console/api/fleet/devices -> HTTP 200 (${devData.devices.length} shown of ${devData.total_matching}${emptyLabel}; missing inventory=${devData.metadata.missing_inventory_devices}, missing model=${devData.metadata.components_without_model_count})`);
      }
    } catch {
      setStatus("devices", "error", "GET /console/api/fleet/devices failed");
    }

  };

  const syncDiagnostics = async () => {
    try {
      const diagRes = await fetch(`/console/api/fleet/diagnostics?${diagParams.toString()}`, {
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!diagRes.ok) {
        setStatus("diagnostics", `http-${diagRes.status}`, `GET /console/api/fleet/diagnostics -> HTTP ${diagRes.status}`);
      } else {
        const diagData = await diagRes.json();
        setStatus("diagnostics", "ok", `GET /console/api/fleet/diagnostics -> HTTP 200 (${diagData.diagnostics.length} shown of ${diagData.total_assignments}; unique evidence=${diagData.deduplicated_evidence_count}, duplicates removed=${diagData.duplicate_evidence_removed})`);
      }
    } catch {
      setStatus("diagnostics", "error", "GET /console/api/fleet/diagnostics failed");
    }
  };

  const syncAdminChecks = async () => {

    const csrfInput = document.querySelector('form[action="/auth/logout"] input[name="_csrf"]');
    const csrfToken = csrfInput ? csrfInput.value : "";
    const reqBody = {
      schema: "device-audit.component-cohorts-request.v1",
      window_start: ds.windowStart,
      window_end: ds.windowEnd,
      baseline_window_start: ds.baselineStart,
      baseline_window_end: ds.baselineEnd,
      group_by: ds.groupBy || "component",
    };
    if (ds.groupId) reqBody.group_id = ds.groupId;
    if (ds.networkSegmentId) reqBody.network_segment_id = ds.networkSegmentId;
    if (ds.componentType) reqBody.component_type = ds.componentType;
    if (ds.deviceId) reqBody.device_ids = [ds.deviceId];

    try {
      const cohortRes = await fetch("/console/api/fleet/component-cohorts", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify(reqBody),
      });
      if (!cohortRes.ok) {
        setStatus("cohorts", `http-${cohortRes.status}`, `POST /console/api/fleet/component-cohorts -> HTTP ${cohortRes.status}`);
      } else {
        const cohortData = await cohortRes.json();
        const dupCur = cohortData.denominators ? cohortData.denominators.current_duplicate_reports_removed : 0;
        const dupBase = cohortData.denominators ? cohortData.denominators.baseline_duplicate_reports_removed : 0;
        setStatus("cohorts", "ok", `POST /console/api/fleet/component-cohorts -> HTTP 200 (${cohortData.cohorts.length} cohort(s); duplicates removed cur=${dupCur} base=${dupBase})`);
      }
    } catch {
      setStatus("cohorts", "error", "POST /console/api/fleet/component-cohorts failed");
    }

    try {
      const batchRes = await fetch("/console/api/fleet/component-batch-recommendations", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify(reqBody),
      });
      if (!batchRes.ok) {
        setStatus("batch", `http-${batchRes.status}`, `POST /console/api/fleet/component-batch-recommendations -> HTTP ${batchRes.status}`);
      } else {
        const batchData = await batchRes.json();
        setStatus("batch", "ok", `POST /console/api/fleet/component-batch-recommendations -> HTTP 200 (${batchData.recommendations.length} recommendation(s); status=${batchData.status})`);
      }
    } catch {
      setStatus("batch", "error", "POST /console/api/fleet/component-batch-recommendations failed");
    }
  };

  syncDevices();
  syncDiagnostics();
  if (ds.canAdmin === "true") syncAdminChecks();
}

// Finality-aware chain receipt verification for one audit manifest (#129).
// Every verdict has its own label, class and explanation. Only fields that
// the verification API marks as public are rendered, always via textContent.
const chainRoot = document.querySelector('[data-chain-verification="true"]');
if (chainRoot) {
  const button = chainRoot.querySelector("[data-chain-verify-button]");
  const out = chainRoot.querySelector("[data-chain-verify-result]");
  const manifestId = chainRoot.dataset.manifestId;
  const verdicts = {
    verified: ["Finalized and verified", "current", "The evidence was recomputed, the commitment matches and two nodes agree it is finalized on chain. This shows integrity and finality only, not that an endpoint reported truthfully."],
    pending: ["Pending finality", "blocked", "The anchor is not final yet. It may still finalize; refresh later. Nothing is verified."],
    reverted: ["Reverted", "denied", "The anchoring transaction failed, was reorganized away or can no longer land. The manifest is not anchored."],
    wrong_digest: ["Digest mismatch", "denied", "A recomputed digest differs from the recorded or on-chain commitment. Do not rely on this anchor."],
    wrong_chain: ["Wrong chain or contract", "denied", "The anchor request or node does not match the pinned chain and registry contract."],
    evidence_missing: ["Evidence missing", "denied", "The manifest or a referenced record is absent, so the commitment cannot be recomputed."],
    evidence_expired: ["Evidence expired", "denied", "The manifest or a record is past retention, so its bytes cannot be recomputed. The receipt is not shown as verified."],
    evidence_invalid: ["Evidence invalid", "denied", "A manifest or device signature does not verify, or its signer is unknown."],
    unverified: ["Not verified", "blocked", "The chain could not be checked or nodes disagree, or no anchor was requested. No verdict is implied."],
  };
  const httpStates = {
    401: ["Session ended", "Sign in again to run verification."],
    403: ["Not permitted", "Administrator access is required to run chain verification."],
    404: ["Manifest or verifier not found", "The manifest does not exist, or this controller does not serve chain verification. No result is shown."],
    503: ["Verification not configured", "This controller has no chain receipt verifier configured, so no chain result is available."],
  };
  const row = (label, value) => {
    const div = document.createElement("div");
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    const code = document.createElement("code");
    code.textContent = value;
    dd.append(code);
    div.append(dt, dd);
    return div;
  };
  const show = (state, label, text, extra) => {
    out.replaceChildren();
    out.dataset.state = state;
    const badge = document.createElement("span");
    badge.className = "device-status";
    badge.dataset.state = state;
    badge.dataset.verdict = label.key || "";
    badge.textContent = label.text;
    const p = document.createElement("p");
    p.textContent = text;
    out.append(badge, p);
    if (extra) out.append(extra);
  };
  const render = (data) => {
    const [text, state, explain] = verdicts[data.verdict] || ["Unrecognized result", "blocked", "The service returned a verdict this console does not recognise, so nothing is verified."];
    const dl = document.createElement("dl");
    dl.className = "inventory-meta";
    dl.append(row("Verdict", `${data.verdict}${data.reason ? ` (${data.reason})` : ""}`));
    dl.append(row("Off-chain evidence", data.evidence_status || "unknown"));
    dl.append(row("Anchor state", data.anchor_state || "unverified"));
    dl.append(row("Chain adapter", data.adapter_id || "none"));
    dl.append(row("Commitment ID", data.commitment_id || "none"));
    dl.append(row("Chain commitment", data.chain_commitment_sha256 || "not computed"));
    dl.append(row("Transaction", data.transaction_reference || "none"));
    dl.append(row("Finality verified at", data.finality_verified_at ? new Date(data.finality_verified_at).toISOString() : "not finalized"));
    dl.append(row("Checked at", data.checked_at || "unknown"));
    dl.append(row("Scope", `${data.scope || "integrity_only"} · endpoint truthfulness ${data.endpoint_truthfulness || "not_established"}`));
    const wrap = document.createElement("div");
    wrap.append(dl);
    const refs = Array.isArray(data.references) ? data.references : [];
    if (refs.length) {
      const ul = document.createElement("ul");
      ul.className = "chain-references";
      for (const ref of refs) {
        const li = document.createElement("li");
        li.textContent = `${ref.reference_id}: ${ref.status}${ref.reason ? ` (${ref.reason})` : ""}`;
        ul.append(li);
      }
      wrap.append(ul);
    }
    show(state, { text, key: data.verdict }, explain, wrap);
  };
  let run = 0;
  const verify = async () => {
    const mine = ++run;
    button.disabled = true;
    show("checking", { text: "Checking…", key: "checking" }, "Contacting the verification service. Chain nodes are read live, so this can take a moment.");
    try {
      const res = await fetch(`/console/api/audit-manifests/${encodeURIComponent(manifestId)}/anchor/verification`, {
        credentials: "same-origin",
        cache: "no-store",
        headers: { Accept: "application/json" },
      });
      if (mine !== run) return;
      if (!res.ok) {
        const [text, explain] = httpStates[res.status] || [`Verification failed (HTTP ${res.status})`, "The verification service returned an error. No result is shown."];
        show(res.status === 503 ? "blocked" : "denied", { text, key: `http-${res.status}` }, explain);
      } else {
        render(await res.json());
      }
    } catch {
      if (mine === run) show("denied", { text: "Verification unreachable", key: "network-error" }, "The verification request failed. No result is shown; try again.");
    } finally {
      if (mine === run) button.disabled = false;
    }
  };
  button.addEventListener("click", verify);
  verify();
}

// Admin enrollment: POST /admin/bootstrap-tokens needs a fresh admin session
// and the session CSRF token. The token is shown once and never stored here.
const enrollForm = document.getElementById("enroll-form");
if (enrollForm) {
  const result = document.getElementById("enroll-result");
  const csrfInput = document.querySelector('form[action="/auth/logout"] input[name="_csrf"]');
  const say = (state, nodes) => {
    result.hidden = false;
    result.dataset.state = state;
    result.replaceChildren(...nodes);
  };
  const el = (tag, text) => {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  };
  const failures = {
    401: "Your session has ended. Sign in again.",
    403: "Token issuance was refused. It needs HTTPS and an administrator sign-in from the last five minutes; sign in again over HTTPS.",
    409: "This device ID is already enrolled or has an unused token.",
  };
  enrollForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = enrollForm.querySelector("button");
    const deviceId = new FormData(enrollForm).get("device_id");
    button.disabled = true;
    say("pending", [el("p", "Issuing token…")]);
    try {
      const res = await fetch("/admin/bootstrap-tokens", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": csrfInput ? csrfInput.value : "" },
        body: JSON.stringify({ schema_version: "device-audit.bootstrap-token-request.v1", device_id: deviceId }),
      });
      if (!res.ok) {
        // A 403 has several causes. Use the reported reason when there is one.
        let reason = "";
        try {
          reason = (await res.json()).reason || "";
        } catch {}
        const message =
          res.status === 403 && reason === "tls_required"
            ? "Token issuance needs HTTPS. Open the console over https:// and try again."
            : failures[res.status] || `The token was not issued (HTTP ${res.status}).`;
        say("error", [el("p", message)]);
        return;
      }
      // The agent reads the whole credential (deployment, device, secret and
      // expiry), so hand over the response exactly as issued.
      const token = await res.json();
      const command = `endpoint-agent --enroll --state-dir <state-dir> --enrollment-origin ${window.location.origin} < bootstrap.json`;
      say("issued", [
        el("p", `Credential for ${token.device_id}, valid until ${new Date(token.expires_at).toLocaleString()}. It is shown only once.`),
        el("code", JSON.stringify(token)),
        el("p", "On the endpoint, save it as bootstrap.json and run:"),
        el("code", command),
      ]);
      enrollForm.reset();
    } catch {
      // The server may have issued the token before the response was lost.
      say("error", [
        el("p", `Token issuance could not be confirmed. A token may already exist for ${deviceId}; if a retry reports it is already enrolled or has an unused token, wait for it to expire.`),
      ]);
    } finally {
      button.disabled = false;
    }
  });
}

// Workspace roster: move each age marker as time passes since the server
// evaluated it. Labels keep the server's classification; only the markers and
// ages are projected, and a moved marker is flagged until the page is refreshed.
const overview = document.querySelector("[data-overview]");
if (overview) {
  const stale = Number(overview.dataset.staleSeconds);
  const offline = Number(overview.dataset.offlineSeconds);
  // Count from navigation start, not script start, so time spent loading the
  // page is included. It avoids comparing the client clock with the server's.
  const loaded = performance.timeOrigin || Date.now();
  const position = (age) => {
    if (age <= 0) return 0;
    if (age < stale) return 40 * age / stale;
    if (age < offline) return 40 + 38 * (age - stale) / (offline - stale);
    if (age < 3600) return 78 + 19 * (age - offline) / (3600 - offline);
    return 97;
  };
  const human = (s) => {
    s = Math.floor(s);
    if (s < 60) return `${s}s`;
    if (s < 3600) {
      const m = Math.floor(s / 60), r = s % 60;
      return r ? `${m}m ${String(r).padStart(2, "0")}s` : `${m}m`;
    }
    if (s < 172800) return `${Math.floor(s / 3600)}h ${String(Math.floor(s % 3600 / 60)).padStart(2, "0")}m`;
    return `${Math.floor(s / 86400)}d`;
  };
  const band = (age) => (age >= offline ? "offline" : age >= stale ? "stale" : "current");
  const rows = [...overview.querySelectorAll(".roster-row[data-age-seconds]")].map((row) => ({
    row, base: Number(row.dataset.ageSeconds),
    age: row.querySelector("[data-age]"),
    marker: row.querySelector(".ruler-marker"),
    trail: row.querySelector(".ruler-trail"),
  }));
  const since = overview.querySelector("[data-since]");
  const tick = () => {
    const elapsed = (Date.now() - loaded) / 1000;
    if (since && elapsed >= 5) {
      since.hidden = false;
      since.textContent = ` (${human(elapsed)} ago)`;
    }
    for (const r of rows) {
      const age = r.base + elapsed;
      const x = `${position(age).toFixed(2)}%`;
      r.marker?.setAttribute("cx", x);
      r.trail?.setAttribute("x2", x);
      if (r.age) r.age.textContent = `${human(age)} ago`;
      const state = r.row.dataset.state;
      if (state !== "revoked" && band(age) !== state) r.row.dataset.drift = band(age);
    }
  };
  window.setInterval(tick, 1000);
}
