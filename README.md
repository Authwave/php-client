PHP client library to implement Authwave in your application
============================================================

Authwave handles authentication through a hosted or self-hosted provider, while this library makes the authenticated user's identity available to a PHP application. The provider presents the login screens; the client manages the encrypted exchange and remembers the user in the application's session.

Register an application deployment with your [Authwave provider](https://github.com/Authwave/provider), configure its client return URI, and keep its complete client key in server-side configuration.

Installation
------------

The client requires PHP 8.4 or later and the Sodium extension.

```bash
composer require authwave/php-client
```

Basic usage
-----------

For a small application served at `/`, the following page shows a login link and greets the authenticated visitor. Set `AUTHWAVE_CLIENT_KEY` in the server environment to the complete provider-issued key, including its deployment identifier and secret.

```php
<?php
use Authwave\Authenticator;
use Authwave\AuthUser;

require __DIR__ . "/vendor/autoload.php";
session_start();

$clientKey = getenv("AUTHWAVE_CLIENT_KEY");
if($clientKey === false || $clientKey === "") {
	throw new RuntimeException("Set AUTHWAVE_CLIENT_KEY before running the application.");
}

$auth = new Authenticator(
	clientKey: $clientKey,
	currentUriPath: $_SERVER["REQUEST_URI"],
	onAuthenticated: function(AuthUser $user):void {
		error_log("Authentication completed for user " . $user->id);
	},
);

if(isset($_GET["login"])) {
	$auth->setReturnUri("/");
	$auth->login();
}

if($auth->isLoggedIn()) {
	$user = $auth->getAuthUser();
	$email = htmlspecialchars($user->email, ENT_QUOTES, "UTF-8");
	echo "<p>You are logged in as <strong>$email</strong>.</p>";
}
else {
	echo '<p><a href="?login">Log in</a></p>';
}
```

Load the autoloader before starting the session, and construct `Authenticator` before sending output. Its constructor processes returning authentication responses and can redirect immediately. Run the same setup on every route that can receive a login response.

Successful authentication regenerates the native session ID before storing the user and removes the old session. Unrelated session data is preserved. With a custom session container, pass a `regenerateSession` callback which replaces the ID, invalidates the old session and preserves the current data. If rotation fails, throw an exception so authentication stops. Ordinary session restoration does not rotate the ID.

`Authenticator` throws `Authwave\InvalidClientKeyException` immediately if the client key is blank or malformed. Supply the complete deployment key, including the deployment identifier and 32-byte secret. This checks the key's structure locally; the provider still verifies the deployment. Exception messages never include the supplied key.

`getAuthUser()` provides the read-only `id` and `email` properties. Use the user ID to associate local records with an account, and keep permission checks in the application.

The `onAuthenticated` callback runs when a new authentication completes, before the client removes the response parameter with a redirect. It does not run when a user is restored from the session. The callback is marked before invocation and is not retried automatically if it throws.

Login destinations and self-hosting
----------------------------------

Use `setReturnUri()` before login to choose an application path, query string and fragment:

```php
$auth->setReturnUri("/members/orders?status=open#latest");
$auth->login();
```

Without an override, login requests the current URI. The provider accepts root-relative paths and absolute URLs matching the deployment's configured client scheme, host and effective port. Invalid or external destinations fall back to the configured client return URI.

The `authwaveHost` constructor argument selects the provider and defaults to `login.authwave.com`. For a self-hosted provider, supply its scheme, host and optional port, such as `https://login.example.com`.

A token can encrypt only its first complete request. Repeating the same request is allowed; a different payload raises TokenReuseException. Create a fresh token for a different action or return query, and do not copy tokens or reuse supplied IVs. Session serialisation retains the binding. Tokens restored from older sessions without a binding can still decrypt responses, but require a fresh token to start another request.

Logging out
-----------

After the application's normal POST and CSRF checks, call `logout()` before sending output:

```php
$auth->logout("/signed-out");
```

The client clears its stored and in-memory authentication state, preserving unrelated session data, then redirects to the provider to clear its session. An explicit destination takes priority over `setReturnUri()`. Without either setting, the provider uses the deployment's default return location. Relative logout paths are resolved against the deployment's client URI. Keep destinations under application control.

The default redirect handler ends the request. Custom handlers must transfer control appropriately; the authenticator is already logged out when they run. The default development fake user is logged out locally without visiting the provider.

Receiving an administrator-created user
--------------------------------------

Construct `Authenticator` as usual, passing the current URI including its query
string. It automatically recognises `AUTHWAVE_NEW_USER` and `AUTHWAVE_NEW_USER_IV`
in the query string, validates and decrypts the payload, and exposes the identity through
`isLoggedIn()` and `getAuthUser()` for this server-to-server request. The existing
`onAuthenticated` callback also runs, just as it does after browser login.

Your existing user creation/update code can therefore stay in that callback or
in the normal application flow that reads `getAuthUser()`. Upsert by Authwave user
ID so repeated deliveries are safe. There is no new route, request parsing, or
additional callback to implement. For example, reuse your existing save handler:

```php
$auth = new Authenticator(
    $clientKey,
    $currentUri,
    session: $session,
    onAuthenticated: $saveUser,
);
```

The notification does not require a pending login token or write authentication
session data. Existing session data remains unchanged. Normal application code
continues after construction and can persist the returned user in the same way
as during login.

The client adds `Authwave-User-Change: received` to the response after validation and
the callback complete. The provider accepts delivery only when the final response
is 2xx and contains that header. A normal HTML response from an older client has
no acknowledgement; an application error returning 5xx is also a failed delivery.
There is no special HTTP status or response body for the application to produce.

The provider makes a GET request to the existing client login URL. The
`AUTHWAVE_NEW_USER` parameter contains the ciphertext and `AUTHWAVE_NEW_USER_IV`
contains the public IV. Both are URL-encoded, preserving base64 characters such as
`+`. Authenticator removes both parameters from its stored URI before invoking the
application callback. No request body or access to superglobals is needed.
The authenticated encrypted payload contains:

```php
[
    "action" => "user-created",
    "deploymentId" => $deploymentId,
    "issuedAt" => time(),
    "id" => $userId,
    "email" => $email,
]
```

The existing deployment secret authenticates the message; the public IV is fresh
for every attempt. The client rejects the wrong action/deployment, tampering,
invalid identities, and timestamps older than five minutes or more than thirty
seconds ahead. The time bounds are `Token::USER_CHANGE_MAX_AGE` and
`Token::USER_CHANGE_CLOCK_SKEW`, in seconds. Passwords are never included. Use HTTPS
in production.


Receiving a deleted user
------------------------

Pass an `onDeleted` callback when constructing `Authenticator`:

```php
// Assume a UserRepository for persisting users
$createUserCallback = $userRepository->create(...);
$deleteUserCallback = $userRepository->delete(...);

$auth = new Authenticator(
    $clientKey,
    $currentUri,
    session: $session,
    onAuthenticated: $createUserCallback,
    onDeleted: $deleteUserCallback,
);
```

The provider calls the existing client login URL with `AUTHWAVE_DELETE_USER` and
`AUTHWAVE_DELETE_USER_IV`. Construction validates the encrypted `user-deleted`
action, deployment, timestamp and identity before calling `onDeleted`. It does not
invoke `onAuthenticated` or expose the deleted user as logged in. Existing session
contents remain unchanged. Without a deletion callback the request is rejected.

The callback must complete its deletion before returning and be safe to repeat if
the user is already absent. Throw on failure so the request is not acknowledged.
After success the response includes `Authwave-User-Change: received`; the provider
requires a final 2xx response before deleting its own record. There is no separate
route or request parsing to implement. Both notification actions use this header.

Documentation
-------------

Follow the [quick start guide](https://github.com/Authwave/php-client/wiki/Quick-start-guide) for a complete setup, or browse the [wiki](https://github.com/Authwave/php-client/wiki) for session integration, callbacks, destination rules and the API reference.

Running checks
--------------

From the repository root, install development dependencies and run the configured checks:

```bash
composer install
composer test
```

The test script runs PHPUnit, PHPStan, PHP_CodeSniffer and PHPMD. To run the unit tests alone, use `composer phpunit`.

Client keys must contain a non-empty deployment ID, an underscore and a 32-byte secret. Invalid keys throw `InvalidClientKeyException` when constructing the authenticator. Callback response parameters must be non-empty strings containing base64-encoded ciphertext. Invalid parameter shapes or encoding throw `ResponseCipherDecryptionException`; invalid decrypted JSON or identity field types throw `InvalidUserDataSerializationException`. Both callback completion and `Token::decode()` require a string identity (`uuid` or `id`) and a string `email`. Invalid responses leave the pending session unchanged and do not invoke the authentication callback.

For a local test provider, HTTP is supported for hosts ending in `.test`, such as `http://login.realtest.authwave.test:9090`. Configure local DNS or a hosts-file entry for the provider. This exception applies only to HTTP and the complete `.test` hostname suffix; `.authwave-test` and names such as `example.test.com` do not qualify. Other remote providers require HTTPS. Use test accounts on a trusted development network; the suffix does not encrypt traffic or guarantee that it stays on your machine.


Session management
------------------

The provider sends maximum session lifetime, idle timeout and authentication time
in the encrypted authentication response. `Authenticator` stores these settings
and tracks activity in the application's own server-side session. Construct it
on every protected request: session checks are local and make no HTTP requests
to the provider. `0` disables the corresponding limit.

Interactive requests update the local idle timer without extending the maximum
lifetime. Pass `sessionActivity: \Authwave\SessionActivity::BACKGROUND` for polling
and automated refreshes; these requests still check the deadlines but never
extend idle time. Expiry clears local authentication. Your normal
`if(!$authenticator->isLoggedIn()) { $authenticator->login(); }` flow then sends the
user back to the provider for password/security-code authentication.

The policy is a login-time snapshot. Changes in provider settings apply after
reauthentication; the provider cannot immediately revoke an authenticated local
session or observe subsequent activity. Its session list contains estimated
records for these clients. Replayed authentication callbacks cannot refresh
local idle timers or revive expired authentication. Local checks also work
while the provider is unavailable; the provider is needed again to authenticate.

The signed session-validation API is retained only for compatibility with older
clients. The current `Authenticator` does not use it. Upgrading from provider-validated
sessions requires a fresh login to obtain the timeout policy; cached managed
sessions without that policy are not treated as unlimited. Applications may enforce
additional local timeouts. Do not replace the authenticator with a separate
long-lived login flag populated by an authentication callback.
