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
