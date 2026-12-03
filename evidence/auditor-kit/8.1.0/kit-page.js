document.querySelectorAll("button.copy").forEach(function(b){b.addEventListener("click",function(){var t=document.getElementById(b.dataset.for).textContent.trim();function ok(){b.textContent="Copied";setTimeout(function(){b.textContent="Copy"},2000)}function fb(){var a=document.createElement("textarea");a.value=t;document.body.appendChild(a);a.select();document.execCommand("copy");document.body.removeChild(a);ok()}if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(ok,fb)}else{fb()}})});
(function() {
  var form = document.getElementById('finding-form'), out = document.getElementById('finding-result');
  form.addEventListener('submit', async function(ev) {
    ev.preventDefault();
    var fd = new FormData(form), payload = { affected_release: 'kit-' + form.dataset.version };
    fd.forEach(function(val, key) { if (String(val).trim()) payload[key] = String(val).trim(); });
    out.textContent = 'Submitting\u2026';
    try {
      var res = await fetch('/api/v1/audit/findings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      var data = await res.json();
      if (res.ok) {
        out.textContent = 'Received: ' + data.finding_id + ' (status ' + data.status + '). Keep this ID; track it at ' + data.tracking_url;
        form.reset();
      } else {
        var d = data.detail;
        out.textContent = 'Not accepted (HTTP ' + res.status + '): ' + (typeof d === 'string' ? d : (d || []).map(function(x) { return (x.loc || []).slice(-1)[0] + ': ' + x.msg; }).join('; '));
      }
    } catch (err) { out.textContent = 'Could not reach the findings service: ' + err.message; }
  });
})();
