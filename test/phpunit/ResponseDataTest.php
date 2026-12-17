<?php
namespace Authwave\Test;

use Authwave\ResponseData\UserResponseData;
use PHPUnit\Framework\TestCase;

class ResponseDataTest extends TestCase {
	public function testAccessorsReturnConfiguredData():void {
		$sut = new UserResponseData(
			"user-id",
			"person@example.com",
			"Welcome",
		);

		self::assertSame("user-id", $sut->getId());
		self::assertSame("person@example.com", $sut->getEmail());
		self::assertSame("Welcome", $sut->getMessage());
	}
	public function testFromJsonPreservesSessionPolicy():void {
		$sut = UserResponseData::fromJson(json_encode([
			"id" => "user-id",
			"email" => "person@example.com",
			"sessionId" => "session-id",
			"expiresAt" => 2000000000,
			"maximumLifetimeMinutes" => 60,
			"idleTimeoutMinutes" => 15,
			"authenticatedAt" => 1999996400,
		]));

		self::assertSame("session-id", $sut->sessionId);
		self::assertSame(2000000000, $sut->expiresAt);
		self::assertSame(60, $sut->maximumLifetimeMinutes);
		self::assertSame(15, $sut->idleTimeoutMinutes);
		self::assertSame(1999996400, $sut->authenticatedAt);
	}
}
