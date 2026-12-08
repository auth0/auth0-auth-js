// Signs in with a passkey: gets the options from this application's server, asks the authenticator, and sends the
// result back as JSON. `auth_session` never leaves the server.
(function () {
  var button = document.getElementById('passkey');
  var csrf = button.dataset.csrf;

  function bytes(base64url) {
    var base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    return Uint8Array.from(atob(base64), function (char) {
      return char.charCodeAt(0);
    });
  }

  function text(buffer) {
    var binary = '';
    new Uint8Array(buffer).forEach(function (byte) {
      binary += String.fromCharCode(byte);
    });
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // `credential.toJSON()` where the browser has it. Otherwise the binary fields are encoded by hand, which is
  // all the SDK needs.
  function toJSON(credential) {
    if (typeof credential.toJSON === 'function') {
      return credential.toJSON();
    }
    var response = credential.response;
    return {
      id: credential.id,
      rawId: text(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || undefined,
      clientExtensionResults: credential.getClientExtensionResults(),
      response: {
        clientDataJSON: text(response.clientDataJSON),
        authenticatorData: text(response.authenticatorData),
        signature: text(response.signature),
        userHandle: response.userHandle ? text(response.userHandle) : undefined,
      },
    };
  }

  function show(message) {
    var element = document.getElementById('passkey-message');
    if (element) {
      element.textContent = message;
    }
  }

  button.addEventListener('click', async function () {
    button.disabled = true;
    show('');
    var credential;
    try {
      var options = (await (await fetch('/login/passkey/options')).json()).authnParamsPublicKey;
      var publicKey =
        typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function'
          ? PublicKeyCredential.parseRequestOptionsFromJSON(options)
          : {
              challenge: bytes(options.challenge),
              rpId: options.rpId,
              timeout: options.timeout,
              userVerification: options.userVerification,
              allowCredentials: (options.allowCredentials || []).map(function (entry) {
                return Object.assign({}, entry, { id: bytes(entry.id) });
              }),
            };
      credential = await navigator.credentials.get({ publicKey: publicKey });
    } catch (error) {
      // The user cancelled the prompt, or the browser has no passkey for this site: nothing was sent. A page on the
      // wrong origin for the `rpId` ends here too, with a `SecurityError`.
      show(
        error && error.name === 'SecurityError'
          ? 'This page cannot use that passkey. Open the site on the domain the passkey belongs to.'
          : 'No passkey was used.'
      );
      button.disabled = false;
      return;
    }

    try {
      var response = await fetch('/login/passkey', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ _csrf: csrf, credential: toJSON(credential) }),
      });
      var result = await response.json();
      // `/login` shows the next step, with a message when the passkey was not accepted.
      window.location.href = result.status === 'complete' ? '/profile' : '/login';
    } catch {
      show('We could not reach the sign-in service. Please try again.');
      button.disabled = false;
    }
  });
})();
