<?php
namespace Authwave\Test;

use Authwave\NotLoggedInException;
use Authwave\SessionData;
use Authwave\Token;
use Authwave\ResponseData\UserResponseData;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\TestCase;

#[AllowMockObjectsWithoutExpectations]
class SessionDataTest extends TestCase {
	public function testLocalIdleOnlyTracksInteractiveActivityAndSurvivesSerialization():void {
		$data = new UserResponseData("user", "user@example.test", maximumLifetimeMinutes: 10,
			idleTimeoutMinutes: 2, authenticatedAt: 1000);
		$background = new SessionData(data: $data);
		self::assertTrue($background->validateActivity(false, 1110));
		self::assertFalse($background->validateActivity(false, 1120));
		$interactive = new SessionData(data: $data);
		self::assertTrue($interactive->validateActivity(true, 1110));
		$restored = unserialize(serialize($interactive));
		self::assertTrue($restored->validateActivity(false, 1200));
		self::assertFalse($restored->validateActivity(false, 1230));
	}

	public function testActivityCannotExtendAbsoluteLifetimeAndZeroDisablesBothLimits():void {
		$limited = new SessionData(data: new UserResponseData("user", "user@example.test",
			maximumLifetimeMinutes: 10, idleTimeoutMinutes: 5, authenticatedAt: 1000));
		self::assertTrue($limited->validateActivity(true, 1250));
		self::assertTrue($limited->validateActivity(true, 1500));
		self::assertFalse($limited->validateActivity(true, 1600));
		$unlimited = new SessionData(data: new UserResponseData("user", "user@example.test", authenticatedAt: 1000));
		self::assertTrue($unlimited->validateActivity(false, 1000000000));
	}

	public function testOlderManagedSessionWithoutPolicyRequiresFreshAuthentication():void {
		$old = new SessionData(data: new UserResponseData("user", "user@example.test",
			sessionId: "old-session", expiresAt: time() + 3600));
		self::assertFalse($old->validateActivity(true));
	}

	public function testReturnQuery():void {
		$sut = new SessionData(null, null, "signup=free");

		self::assertSame("signup=free", $sut->getReturnQuery());
	}

	public function testGetTokenNull() {
		$sut = new SessionData();
		self::expectException(NotLoggedInException::class);
		$sut->getToken();
	}

	public function testGetToken() {
		$token = self::createMock(Token::class);
		$sut = new SessionData($token);
		self::assertSame($token, $sut->getToken());
	}

	public function testGetUserDataNull() {
		$sut = new SessionData();
		self::expectException(NotLoggedInException::class);
		$sut->getData();
	}

	public function testGetUserData() {
		$token = self::createMock(Token::class);
		$userData = self::createMock(UserResponseData::class);
		$sut = new SessionData($token, $userData);
		self::assertSame($userData, $sut->getData());
	}

	public function testAuthenticationCallbackStateDefaultsToFalse():void {
		self::assertFalse((new SessionData())->hasInvokedAuthenticationCallback());
	}

	public function testAuthenticationCallbackStateCanBePersisted():void {
		$sut = new SessionData();

		$sut->markAuthenticationCallbackInvoked();

		self::assertTrue($sut->hasInvokedAuthenticationCallback());
	}
}
