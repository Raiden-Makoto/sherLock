function renderState(state) {
  const { flags = [], mobileAlert, status, lastAnalyzed } = state;
  const allFlags = [...flags];

  // Logic to determine dot color
  let dotType = 'safe';
  if (allFlags.length > 0) {
    const hasDanger = allFlags.some(f => f.severity === 'danger');
    dotType = hasDanger ? 'danger' : 'warning';
  }
  
  // Apply dynamic color to larger dot
  if (status === 'SCANNING') {
    setStatus('scanning', 'Analyzing site integrity...');
  } else {
    setStatus(dotType, allFlags.length === 0 ? 'Site Secure' : `${allFlags.length} Security Flags Detected`);
  }

  updateMobileSection(mobileAlert);
  renderFlags(allFlags);

  if (lastAnalyzed) {
    const diff = Math.round((Date.now() - lastAnalyzed) / 1000);
    document.getElementById('activityInfo').textContent = `Verification completed ${diff < 60 ? diff + 's ago' : Math.round(diff / 60) + 'm ago'}`;
  }
}