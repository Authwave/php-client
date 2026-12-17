<?php
namespace Authwave;

use Closure;
use GT\Session\SessionContainer;

class SessionRegenerator {
	private readonly ?Closure $callback;

	public function __construct(
		?callable $callback = null,
	) {
		$this->callback = $callback === null ? null : Closure::fromCallable($callback);
	}

	public function __invoke(SessionContainer $session):void {
		if($this->callback !== null) {
			($this->callback)();
			return;
		}
		if(!$session instanceof GlobalSessionContainer) {
			throw new SessionRegenerationException(
				"Provide regenerateSession for a custom session container."
			);
		}
		$session->regenerate();
	}
}
