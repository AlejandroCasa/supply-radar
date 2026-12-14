export async function bootstrapCockpit() {
  const statusEl = document.getElementById("status-line");
  if (!statusEl) {
    return;
  }
  try {
    const response = await fetch("/api/v1/meta");
    if (!response.ok) {
      return;
    }
    const payload = await response.json();
    statusEl.textContent = `Engine ${payload.mode} ready for: ${payload.supported_inputs.join(", ")}`;
  } catch {
    statusEl.textContent = "Offline metadata unavailable.";
  }
}

bootstrapCockpit();
