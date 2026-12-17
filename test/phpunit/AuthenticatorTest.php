<?php
namespace Authwave\Test;

use Authwave\Authenticator;
use Authwave\AuthUser;
use Authwave\InvalidClientKeyException;
use GT\Session\SessionContainer;
use PHPUnit\Framework\Attributes\DataProvider;
use Authwave\NotLoggedInException;
use Authwave\ProviderUri\BaseProviderUri;
use Authwave\ProviderUri\LoginUri;
use Authwave\RedirectHandler;
use Authwave\ResponseData\BaseResponseData;
use Authwave\SessionData;
use Authwave\SessionNotStartedException;
use Authwave\Token;
use Authwave\ResponseData\UserResponseData;
use GT\Cipher\CipherText;
use GT\Cipher\InitVector;
use GT\Http\Uri;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\WithoutErrorHandler;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\UriInterface;

#[AllowMockObjectsWithoutExpectations]
class AuthenticatorTest extends TestCase {
	public function testExpiredCallbackCannotRestartLocalIdleTimers():void {
		$secret = str_repeat("s", 32);
		$token = new Token($secret);
		$data = new UserResponseData("user", "user@example.test", sessionId: "session", expiresAt: 0,
			idleTimeoutMinutes: 1, authenticatedAt: time() - 120);
		$session = $this->createMock(SessionContainer::class);
		$session->method("get")->willReturn(new SessionData($token, $data));
		$session->expects(self::once())->method("remove")->with(SessionData::class);
		$message = new \GT\Cipher\Message\PlainTextMessage(json_encode([
			"id" => "user", "email" => "user@example.test", "sessionId" => "session", "expiresAt" => 0,
			"idleTimeoutMinutes" => 1, "authenticatedAt" => time() - 120,
		]), $token->getSecretIv());
		$cipher = $message->encrypt(new \GT\Cipher\Key($secret));
		$redirect = $this->createMock(RedirectHandler::class);
		$redirect->expects(self::once())->method("redirect");
		$sut = new Authenticator("deployment_" . $secret,
			"/?" . http_build_query(["AUTHWAVE_RESPONSE_DATA" => (string)$cipher]),
			authwaveHost: "http://127.0.0.1:1", session: $session, redirectHandler: $redirect,
			onAuthenticated: function():void { self::fail("An expired callback must not authenticate."); });
		self::assertFalse($sut->isLoggedIn());
	}

	#[DataProvider("localSessions")]
	public function testCachedAuthenticationUsesLocalTimeoutsWithoutTheProvider(int $maximum,
		int $idle, int $age, bool $expected):void {
		$secret = str_repeat("s", 32);
		$data = new UserResponseData("user", "user@example.test", sessionId: "session", expiresAt: 0,
			maximumLifetimeMinutes: $maximum, idleTimeoutMinutes: $idle, authenticatedAt: time() - $age);
		$session = $this->createMock(SessionContainer::class);
		$session->method("get")->willReturn(new SessionData(new Token($secret), $data));
		$session->expects($expected ? self::never() : self::once())->method("remove");
		$sut = new Authenticator("deployment_" . $secret, "/", authwaveHost: "http://127.0.0.1:1",
			session: $session, sessionActivity: \Authwave\SessionActivity::BACKGROUND);
		self::assertSame($expected, $sut->isLoggedIn());
	}

	public static function localSessions():iterable {
		yield "unlimited" => [0, 0, 86400, true];
		yield "lifetime elapsed" => [1, 0, 120, false];
		yield "idle elapsed" => [0, 1, 120, false];
		yield "both active" => [30, 15, 60, true];
	}

	public function testEncryptedCallbackCarriesTimeoutPolicyWithoutContactingProvider():void {
		$secret = str_repeat("s", 32);
		$token = new Token($secret);
		$state = new SessionData($token);
		$session = $this->createMock(SessionContainer::class);
		$session->method("get")->willReturnCallback(function()use(&$state) { return $state; });
		$session->method("set")->willReturnCallback(function(string $key, $value)use(&$state):void { $state = $value; });
		$session->expects(self::never())->method("remove");
		$message = new \GT\Cipher\Message\PlainTextMessage(json_encode([
			"id" => "user", "email" => "user@example.test", "sessionId" => "session", "expiresAt" => 0,
			"maximumLifetimeMinutes" => 0, "idleTimeoutMinutes" => 300, "authenticatedAt" => time(),
		]), $token->getSecretIv());
		$cipher = $message->encrypt(new \GT\Cipher\Key($secret));
		$redirect = $this->createStub(RedirectHandler::class);
		$sut = new Authenticator("deployment_" . $secret,
			"/?" . http_build_query(["AUTHWAVE_RESPONSE_DATA" => (string)$cipher]),
			authwaveHost: "http://127.0.0.1:1", session: $session, redirectHandler: $redirect,
			regenerateSession: static function():void {});
		self::assertTrue($sut->isLoggedIn());
		self::assertSame(300, $state->getData()->idleTimeoutMinutes);
		$restored = new Authenticator("deployment_" . $secret, "/", authwaveHost: "http://127.0.0.1:1", session: $session);
		self::assertTrue($restored->isLoggedIn());
	}

	#[DataProvider("invalidClientKeys")]
	public function testConstruct_rejectsInvalidClientKeyBeforeSessionAccess(string $clientKey):void {
		$session = self::createMock(SessionContainer::class);
		$session->expects(self::never())->method("get");

		self::expectException(InvalidClientKeyException::class);
		self::expectExceptionMessage(
			"Authwave client key is missing or invalid. Configure the complete client key supplied for your deployment.",
		);
		$sut = new Authenticator($clientKey, "/", session: $session);
	}

	/** @return iterable<string, array{string}> */
	public static function invalidClientKeys():iterable {
		yield "missing" => [""];
		yield "whitespace" => [" \t\n"];
		yield "missing separator" => [str_repeat("s", 32)];
		yield "missing deployment" => ["_" . str_repeat("s", 32)];
		yield "missing secret" => ["DEPLOYMENT_example_"];
		yield "short secret" => ["DEPLOYMENT_example_" . str_repeat("s", 31)];
		yield "long secret" => ["DEPLOYMENT_example_" . str_repeat("s", 33)];
	}

	#[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
	#[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
	public function testConstruct_notificationUriDoesNotReadProtectedGlobals():void {
		[$cipher, $iv] = $this->newUserNotification();
		$uri = new Uri("/login/?" . http_build_query([
			"AUTHWAVE_NEW_USER" => $cipher, "AUTHWAVE_NEW_USER_IV" => $iv,
		], encoding_type: PHP_QUERY_RFC3986));

		$protected = $this->createMock(\ArrayAccess::class);
		$protected->expects(self::never())->method("offsetExists");
		$protected->expects(self::never())->method("offsetGet");
		$server = $_SERVER;
		$_SERVER = $protected;

		try {
			$sut = new Authenticator("DEPLOYMENT_test_" . str_repeat("0", 32), $uri);
		}
		finally {
			$_SERVER = $server;
		}

		self::assertTrue($sut->isLoggedIn());
		self::assertSame("new-user", $sut->getAuthUser()->id);
		self::assertSame("new@example.test", $sut->getAuthUser()->email);
		parse_str($sut->getLoginUri(new Token(str_repeat("0", 32)))->getQuery(), $query);
		self::assertSame("/login/", hex2bin($query["u"]));
	}

	#[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
	#[\PHPUnit\Framework\Attributes\PreserveGlobalState(false)]
	#[\PHPUnit\Framework\Attributes\DataProvider("userChangeActions")]
	public function testConstruct_acceptsCallableMethodsForUserChanges(string $action, string $queryKey):void {
		[$cipher, $iv] = $this->newUserNotification(json_encode([
			"action" => $action, "deploymentId" => "DEPLOYMENT_test", "issuedAt" => time(),
			"id" => "changed-user", "email" => "changed@example.test",
		], JSON_THROW_ON_ERROR));
		$created = new \ArrayObject();
		$deleted = new \ArrayObject();
		$uri = new Uri("/login/?" . http_build_query([
			"page" => "2", $queryKey => $cipher, $queryKey . "_IV" => $iv,
		], encoding_type: PHP_QUERY_RFC3986));
		$sut = new Authenticator("DEPLOYMENT_test_" . str_repeat("0", 32), $uri,
			onAuthenticated: [$created, "append"], onDeleted: [$deleted, "append"]);

		$expected = $action === "user-created" ? $created : $deleted;
		$other = $action === "user-created" ? $deleted : $created;
		self::assertCount(1, $expected);
		self::assertCount(0, $other);
		self::assertSame("changed-user", $expected[0]->id);
		self::assertSame("changed@example.test", $expected[0]->email);
		self::assertSame($action === "user-created", $sut->isLoggedIn());

		parse_str($sut->getLoginUri(new Token(str_repeat("0", 32)))->getQuery(), $query);
		self::assertSame("/login/?page=2", hex2bin($query["u"]));
	}

	public static function userChangeActions():iterable {
		yield "creation" => ["user-created", "AUTHWAVE_NEW_USER"];
		yield "deletion" => ["user-deleted", "AUTHWAVE_DELETE_USER"];
	}

	/** @return array{string, string} */
	private function newUserNotification(?string $plain = null):array {
		$plain ??= json_encode(["action" => "user-created", "deploymentId" => "DEPLOYMENT_test", "issuedAt" => time(),
			"id" => "new-user", "email" => "new@example.test"], JSON_THROW_ON_ERROR);
		$iv = new InitVector();
		$message = new \GT\Cipher\Message\PlainTextMessage($plain, $iv);
		return [(string)$message->encrypt(new \GT\Cipher\Key(str_repeat("0", 32))), (string)$iv];
	}

	public function testGetQueryData_preservesRawPlusCharacters():void {
		$reflection = new \ReflectionClass(Authenticator::class);
		/** @var Authenticator $sut */
		$sut = $reflection->newInstanceWithoutConstructor();
		$currentUri = $reflection->getProperty("currentUriPath");
		$currentUri->setValue(
			$sut,
			new Uri("/?AUTHWAVE_RESPONSE_DATA=abc+def%3D%3D"),
		);
		$getQueryData = $reflection->getMethod("getQueryData");

		self::assertSame("abc+def==", $getQueryData->invoke($sut));
	}

	public function testConstruct_withoutStartedSessionThrows() {
		self::expectException(SessionNotStartedException::class);
		new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/"
		);
	}

	public function testIsLoggedIn_falseWithoutSessionData() {
		$_SESSION = [];
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/"
		);
		self::assertFalse($sut->isLoggedIn());
	}

	public function testIsLoggedIn_trueWithSessionData() {
		$userData = self::createMock(UserResponseData::class);
		$sessionData = self::createMock(SessionData::class);
		$sessionData->method("validateActivity")->willReturn(true);
		$sessionData->expects(self::once())
			->method("getData")
			->willReturn($userData);

		/** @noinspection PhpArrayWriteIsNotUsedInspection */
		$_SESSION = [
			SessionData::class => $sessionData
		];

		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/"
		);
		self::assertTrue($sut->isLoggedIn());
	}

	public function testIsLoggedIn_falseWithoutResponseData():void {
		$_SESSION = [SessionData::class => new SessionData(new Token(str_repeat("s", 32)))];

		$sut = new Authenticator("deployment_" . str_repeat("s", 32), "/");

		self::assertFalse($sut->isLoggedIn());
	}

	public function testLogin_createsAndStoresDefaultToken():void {
		$_SESSION = [];
		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())->method("redirect");
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/",
			redirectHandler: $redirectHandler,
		);

		$sut->login();

		self::assertInstanceOf(SessionData::class, $_SESSION[SessionData::class]);
		self::assertInstanceOf(Token::class, $_SESSION[SessionData::class]->getToken());
	}

	public function testLogin_redirectsWithCorrectQueryString() {
		$_SESSION = [];

		$deploymentId = uniqid("deployment-");
		$key = $deploymentId . "_" . str_repeat("s", 32);
		$currentPath = uniqid("/path/") . "?signup=free";

		$cipherString = "example-cipher";
		$cipher = self::createMock(CipherText::class);
		$cipher->method("__toString")->willReturn($cipherString);
		$ivString = "example-iv";

		$iv = self::createMock(InitVector::class);
		$iv->method("__toString")
			->willReturn($ivString);

		$token = self::createMock(Token::class);
		$token->method("generateRequestCipher")
			->willReturn($cipher);
		$token->method("getIv")
			->willReturn($iv);

		$expectedQueryParts = [
			LoginUri::QUERY_STRING_CIPHER => (string)$cipher,
			LoginUri::QUERY_STRING_DEPLOYMENT_ID => $deploymentId,
			LoginUri::QUERY_STRING_INIT_VECTOR => $ivString,
			LoginUri::QUERY_STRING_CURRENT_URI => bin2hex($currentPath),
		];
		$expectedQuery = http_build_query($expectedQueryParts);

		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())
			->method("redirect")
			->with(self::callback(fn(UriInterface $uri) =>
				$uri->getQuery() === $expectedQuery
			));

		$sut = new Authenticator(
			$key,
			$currentPath,
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler
		);
		$sut->login($token);
		self::assertSame("signup=free", $_SESSION[SessionData::class]->getReturnQuery());
	}

	public function testGetAuthUser_returnsId() {
		$exampleId = uniqid("example-id-");

		$userData = self::createMock(UserResponseData::class);
		$userData->method("getId")
			->willReturn($exampleId);
		$sessionData = self::createMock(SessionData::class);
		$sessionData->method("validateActivity")->willReturn(true);
		$sessionData->method("getData")
			->willReturn($userData);

		$_SESSION = [
			SessionData::class => $sessionData,
		];
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/"
		);
		self::assertEquals($exampleId, $sut->getAuthUser()->id);
	}

	public function testGetAuthUser_throwsWhenNotLoggedIn() {
		$_SESSION = [];
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/"
		);
		self::expectException(NotLoggedInException::class);
		$sut->getAuthUser()->email;
	}

	public function testGetAuthUser_returnsEmail() {
		$expectedEmail = "example@example.com";

		$userData = self::createMock(UserResponseData::class);
		$userData->method("getEmail")
			->willReturn($expectedEmail);
		$sessionData = self::createMock(SessionData::class);
		$sessionData->method("validateActivity")->willReturn(true);
		$sessionData->method("getData")
			->willReturn($userData);

		$_SESSION = [
			SessionData::class => $sessionData,
		];
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/"
		);
		self::assertEquals($expectedEmail, $sut->getAuthUser()->email);
	}

	#[WithoutErrorHandler]
	public function testGetUser_emitsDeprecationAndReturnsCompatibilityUser():void {
		$_SESSION = [
			SessionData::class => new SessionData(
				new Token(str_repeat("s", 32)),
				new UserResponseData("user-id", "person@example.com"),
			),
		];
		$sut = new Authenticator("deployment_" . str_repeat("s", 32), "/");
		$deprecation = null;
		set_error_handler(function(int $level, string $message) use (&$deprecation):bool {
			$deprecation = [$level, $message];
			return true;
		});

		try {
			$user = $sut->getUser();
		}
		finally {
			restore_error_handler();
		}

		self::assertSame([
			E_USER_DEPRECATED,
			"Authenticator::getUser() is deprecated; use getAuthUser() instead.",
		], $deprecation);
		self::assertInstanceOf(AuthUser::class, $user);
		self::assertSame($user, $sut->getAuthUser());
	}

	#[WithoutErrorHandler]
	public function testGetUser_throwsWhenNotLoggedIn():void {
		$_SESSION = [];
		$sut = new Authenticator("deployment_" . str_repeat("s", 32), "/");
		set_error_handler(static fn():bool => true);

		try {
			self::expectException(NotLoggedInException::class);
			$sut->getUser();
		}
		finally {
			restore_error_handler();
		}
	}

	public function testConstruct_loginResponsePreservesQueryString() {
		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::never())
			->method("redirect");
		$_SESSION = [];

		new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/example-path/?filter=something",
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler
		);
	}

	public function testConstruct_acceptsPsrUriInterface():void {
		$_SESSION = [];
		$currentUriPath = self::createStub(UriInterface::class);
		$currentUriPath->method("__toString")->willReturn("/psr-path");
		$currentUriPath->method("getQuery")->willReturn("");
		$sut = new Authenticator("deployment_" . str_repeat("s", 32), $currentUriPath);
		$token = self::createStub(Token::class);
		$token->method("generateRequestCipher")->willReturn(self::createStub(CipherText::class));
		$token->method("getIv")->willReturn(self::createStub(InitVector::class));

		parse_str($sut->getLoginUri($token)->getQuery(), $query);

		self::assertSame(
			bin2hex("/psr-path"),
			$query[BaseProviderUri::QUERY_STRING_CURRENT_URI],
		);
	}

	public function testSetReturnUri_overridesLoginReturnLocation():void {
		$_SESSION = [];
		$sut = new Authenticator("deployment_" . str_repeat("s", 32), "/current-path");
		$sut->setReturnUri("/after-login?source=authwave");
		$token = self::createStub(Token::class);
		$token->method("generateRequestCipher")->willReturn(self::createStub(CipherText::class));
		$token->method("getIv")->willReturn(self::createStub(InitVector::class));

		parse_str($sut->getLoginUri($token)->getQuery(), $query);

		self::assertSame(
			bin2hex("/after-login?source=authwave"),
			$query[BaseProviderUri::QUERY_STRING_CURRENT_URI],
		);
	}

	public function testGetAdminUri() {
		$_SESSION = [];
		$auth = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/example-path",
			BaseProviderUri::DEFAULT_BASE_REMOTE_URI
		);
		$sut = $auth->getAdminUri();
		self::assertEquals(
			"/admin/",
			$sut->getPath()
		);
	}

	public function testConstruct_withoutLoginResponse() {
		$currentUri = "/?"
			. Authenticator::RESPONSE_QUERY_PARAMETER
			. "=0123456789abcdef";

		$_SESSION = [];
		$redirectHandler = self::createStub(RedirectHandler::class);
		self::expectException(NotLoggedInException::class);
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			$currentUri,
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler,
		);
		$sut->getAuthUser();
	}

// When the remote provider redirects back to the client application, a query
// string parameter is provided containing encrypted user and config data.
// In this example, we make our own query string parameter, which will NOT
// decrypt properly, and should throw an exception to prevent unauthorised
// access.
	public function testConstruct_withLoginResponse() {
		$keyBytes = str_repeat("0", SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
		$ivBytes = str_repeat("1", SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
		$plainTextMessage = json_encode([
			"id" => "123",
			"email" => "person@example.com",
		]);
		$encryptedMessage = sodium_crypto_secretbox(
			$plainTextMessage,
			$ivBytes,
			$keyBytes,
		);

		$currentUri = "/my-page?filter=example&"
			. Authenticator::RESPONSE_QUERY_PARAMETER
			. "="
			. urlencode(base64_encode($encryptedMessage));

		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())
			->method("redirect")
			->with(self::callback(fn(UriInterface $uri) =>
				$uri->getQuery() === "filter=original"
				&& $uri->getPath() === "/my-page"
			));
		$iv = self::createMock(InitVector::class);
		$iv->method("getBytes")->willReturn($ivBytes);
		$token = self::createMock(Token::class);
		$token->method("getSecretIv")
			->willReturn($iv);

		$sessionData = self::createMock(SessionData::class);
		$sessionData->method("validateActivity")->willReturn(true);
		$sessionData->method("getToken")
			->willReturn($token);
		$sessionData->method("getReturnQuery")->willReturn("filter=original");

		$_SESSION = [
			SessionData::class => $sessionData,
		];
		$authenticatedUser = null;

		new Authenticator(
			"deployment_$keyBytes",
			$currentUri,
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler,
			regenerateSession: static function():void {},
			onAuthenticated: function(AuthUser $user) use (&$authenticatedUser):void {
				$authenticatedUser = $user;
			},
		);

		/** @var SessionData $newSessionData */
		$newSessionData = $_SESSION[SessionData::class];
		self::assertNotSame($sessionData, $newSessionData);
		self::assertInstanceOf(
			SessionData::class,
			$newSessionData
		);
		self::assertInstanceOf(
			BaseResponseData::class,
			$newSessionData->getData()
		);
		self::assertTrue($newSessionData->hasInvokedAuthenticationCallback());
		self::assertInstanceOf(AuthUser::class, $authenticatedUser);
		self::assertSame("person@example.com", $authenticatedUser->email);
	}

	public function testConstruct_callbackRunsAtMostOnceWhenItThrows():void {
		$keyBytes = str_repeat("0", SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
		$ivBytes = str_repeat("1", SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
		$encryptedMessage = sodium_crypto_secretbox(
			json_encode([
				"id" => "user-id",
				"email" => "person@example.com",
			]),
			$ivBytes,
			$keyBytes,
		);
		$currentUri = "/?" . Authenticator::RESPONSE_QUERY_PARAMETER
			. "=" . urlencode(base64_encode($encryptedMessage));
		$iv = self::createStub(InitVector::class);
		$iv->method("getBytes")->willReturn($ivBytes);
		$token = self::createStub(Token::class);
		$token->method("getSecretIv")->willReturn($iv);
		$_SESSION = [SessionData::class => new SessionData($token, returnQuery: "tab=orders")];
		$callbackCount = 0;
		$callback = function(AuthUser $user) use (&$callbackCount):void {
			$callbackCount++;
			throw new \RuntimeException("Application callback failed");
		};

		try {
			new Authenticator(
				"deployment_$keyBytes",
				$currentUri,
				redirectHandler: self::createStub(RedirectHandler::class),
				onAuthenticated: $callback,
				regenerateSession: static function():void {},
			);
			self::fail("Expected the application callback to throw");
		}
		catch(\RuntimeException $exception) {
			self::assertSame("Application callback failed", $exception->getMessage());
		}

		self::assertTrue($_SESSION[SessionData::class]->hasInvokedAuthenticationCallback());
		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())->method("redirect")
			->with(self::callback(fn(UriInterface $uri) => $uri->getQuery() === "tab=orders"));
		new Authenticator(
			"deployment_$keyBytes",
			$currentUri,
			redirectHandler: $redirectHandler,
			onAuthenticated: $callback,
			regenerateSession: static function():void {},
		);

		self::assertSame(1, $callbackCount);
		self::assertSame("tab=orders", $_SESSION[SessionData::class]->getReturnQuery());
	}

	public function testLogin_alreadyLoggedIn() {
		$sessionData = self::createMock(SessionData::class);
		$sessionData->method("validateActivity")->willReturn(true);
		$sessionData->method("getData")
			->willReturn(self::createMock(UserResponseData::class));
		$_SESSION = [
			SessionData::class => $sessionData,
		];

		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::never())
			->method("redirect");

		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/",
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler
		);

		$token = self::createMock(Token::class);
		$requestCipherString = "example-request-cipher";
		$requestCipher = self::createMock(CipherText::class);
		$requestCipher->method("__toString")->willReturn($requestCipherString);
		$ivBytes = "0123456789";
		$iv = self::createMock(InitVector::class);
		$iv->method("__toString")->willReturn($ivBytes);

		$token->method("generateRequestCipher")
			->willReturn($requestCipher);
		$token->method("getIv")
			->willReturn($iv);
		$sut->login($token);
	}

	public function testGetUuidThrowsExceptionWhenNotLoggedIn() {
		$_SESSION = [];
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/"
		);
		self::expectException(NotLoggedInException::class);
		$sut->getAuthUser()->id;
	}

	public function testLogoutCallsLogoutUri() {
		$sessionData = self::createMock(SessionData::class);
		$sessionData->method("validateActivity")->willReturn(true);
		$_SESSION = [
			SessionData::class => $sessionData
		];

		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())
			->method("redirect")
			->with(self::callback(function(UriInterface $uri):bool {
				if($uri->getHost() !== "login.authwave.com") {
					return false;
				}

				parse_str($uri->getQuery(), $queryParts);
				if($queryParts[BaseProviderUri::QUERY_STRING_CURRENT_URI]
				!== bin2hex("/after-logout")) {
					return false;
				}
				return !isset($_SESSION[SessionData::class]);
			}));

		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/",
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler
		);
		$sut->setReturnUri("/after-logout");
		$token = self::createMock(Token::class);
		$cipherString = "example-request-cipher";
		$cipher = self::createMock(CipherText::class);
		$cipher->method("__toString")->willReturn($cipherString);
		$token->method("generateRequestCipher")
			->willReturn($cipher);
		$ivBytes = "01234567890";
		$iv = self::createMock(InitVector::class);
		$iv->method("__toString")->willReturn($ivBytes);
		$token->method("getIv")
			->willReturn($iv);
		$sut->logout(token: $token);
		self::assertArrayNotHasKey(SessionData::class, $_SESSION);
	}

	public function testLogout_createsDefaultToken():void {
		$_SESSION = [];
		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())->method("redirect");
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/",
			redirectHandler: $redirectHandler,
		);

		$sut->logout();

		self::assertArrayNotHasKey(SessionData::class, $_SESSION);
	}

	public function testLogout_clearsFakeUserWithoutRedirect():void {
		$token = new Token(str_repeat("s", 32));
		$_SESSION = [
			SessionData::class => new SessionData(
				$token,
				new UserResponseData("user-id", Authenticator::FAKE_EMAIL),
			),
		];
		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::never())->method("redirect");
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/",
			redirectHandler: $redirectHandler,
		);

		$sut->logout();

		self::assertFalse($sut->isLoggedIn());
		self::assertArrayNotHasKey(SessionData::class, $_SESSION);
	}

	public function testFakeLogin_storesUserAndRemovesCurrentQuery():void {
		$_SESSION = [];
		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())
			->method("redirect")
			->with(self::callback(function(UriInterface $uri):bool {
				parse_str($uri->getQuery(), $query);
				return $uri->getPath() === "/destination"
					&& !isset($query["filter"])
					&& isset($query[Authenticator::RESPONSE_QUERY_PARAMETER]);
			}));
		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/current?filter=active",
			redirectHandler: $redirectHandler,
			regenerateSession: static function():void {},
		);

		$sut->fakeLogin("user-id", redirectTo: "/destination");

		$userData = $_SESSION[SessionData::class]->getData();
		self::assertSame("user-id", $userData->getId());
		self::assertSame(Authenticator::FAKE_EMAIL, $userData->getEmail());
	}

	#[\PHPUnit\Framework\Attributes\DataProvider("provideLogoutRedirect")]
	public function testLogout_usesRequestedRedirect(
		string|UriInterface $redirectTo,
		string $expectedRedirect,
	):void {
		$_SESSION = [];
		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())
			->method("redirect")
			->with(self::isInstanceOf(UriInterface::class));

		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"https://example.com/current/path?old=value",
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler,
		);

		$token = self::createMock(Token::class);
		$cipher = self::createMock(CipherText::class);
		$cipher->method("__toString")->willReturn("example-request-cipher");
		$token->expects(self::once())
			->method("generateRequestCipher")
			->with(http_build_query([
				"action" => "logout",
				"redirectTo" => $expectedRedirect,
			]))
			->willReturn($cipher);
		$iv = self::createMock(InitVector::class);
		$iv->method("__toString")->willReturn("01234567890");
		$token->method("getIv")->willReturn($iv);

		$sut->logout($redirectTo, $token);
	}

	public static function provideLogoutRedirect():array {
		return [
			"path string" => [
				"/you-have-been-logged-out",
				"/you-have-been-logged-out",
			],
			"query string" => [
				"?whatever=something",
				"https://example.com/current/path?whatever=something",
			],
			"URI object" => [
				new Uri("https://example.com/signed-out"),
				"https://example.com/signed-out",
			],
		];
	}

	public function testLogin_redirects() {
		$_SESSION = [];

		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())
			->method("redirect")
			->with(self::callback(fn(UriInterface $uri) =>
				$uri->getHost() === LoginUri::DEFAULT_BASE_REMOTE_URI
			));

		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/",
			LoginUri::DEFAULT_BASE_REMOTE_URI,
			null,
			$redirectHandler
		);

		$token = self::createMock(Token::class);
		$cipherString = "example-request-cipher";
		$cipher = self::createMock(CipherText::class);
		$cipher->method("__toString")->willReturn($cipherString);
		$token->method("generateRequestCipher")
			->willReturn($cipher);
		$ivBytes = "01234567890";
		$iv = self::createMock(InitVector::class);
		$iv->method("__toString")->willReturn($ivBytes);
		$token->method("getIv")
			->willReturn($iv);
		$sut->login($token);
	}

	public function testLogin_redirectsLocalhost() {
		$_SESSION = [];

		$redirectHandler = self::createMock(RedirectHandler::class);
		$redirectHandler->expects(self::once())
			->method("redirect")
			->with(self::callback(fn(UriInterface $uri) =>
				$uri->getScheme() === "http"
				&& $uri->getHost() === "localhost"
				&& $uri->getPort() === 8081
			));

		$sut = new Authenticator(
			"deployment_" . str_repeat("s", 32),
			"/",
			"http://localhost:8081",
			null,
			$redirectHandler
		);
		$token = self::createMock(Token::class);
		$cipherString = "example-request-cipher";
		$cipher = self::createMock(CipherText::class);
		$cipher->method("__toString")->willReturn($cipherString);
		$token->method("generateRequestCipher")
			->willReturn($cipher);
		$ivBytes = "01234567890";
		$iv = self::createMock(InitVector::class);
		$iv->method("__toString")->willReturn($ivBytes);
		$token->method("getIv")
			->willReturn($iv);
		$sut->login($token);
	}
}
