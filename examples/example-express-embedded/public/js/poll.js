// Polls for the approval of a push notification. The page asks this application's server, which asks Auth0
// once per request. Wait `pollInMs` after each answer arrives (not at a fixed rate): Auth0 counts the wait
// from the moment it answered the last poll, and a poll that comes too early gets `slow_down`.
(function () {
  var element = document.getElementById('oob');
  var csrf = element.dataset.csrf;
  // Never faster than once a second, whatever the value says.
  var MIN_WAIT_MS = 1000;
  var failures = 0;

  function wait(ms) {
    setTimeout(poll, Math.max(Number(ms) || 0, MIN_WAIT_MS));
  }

  function poll() {
    fetch('/login/poll', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ _csrf: csrf }),
    })
      .then(function (response) {
        // An answer that is not JSON (a refused form, a proxy error page) will not get better: stop.
        var type = response.headers.get('content-type') || '';
        if (type.indexOf('application/json') === -1) {
          throw new Error('not JSON');
        }
        return response.json();
      })
      .then(function (result) {
        failures = 0;
        if (result.done && !result.failed) {
          window.location.href = '/profile';
        } else if (result.done || result.reload) {
          // The login ended, or it moved on: /login shows what is stored, with a message if any.
          window.location.href = '/login';
        } else {
          wait(result.pollInMs || element.dataset.pollInMs);
        }
      })
      .catch(function () {
        // A network failure is worth a few more tries. After that, say so instead of polling for ever.
        failures += 1;
        if (failures < 3) {
          wait(element.dataset.pollInMs);
        } else {
          element.textContent = 'We lost the connection. Reload the page to try again.';
        }
      });
  }

  wait(element.dataset.pollInMs);
})();
