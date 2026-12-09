<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\ValueAbstracts;

use SimpleSAML\Module\oidc\Codebooks\AuthCodeSealOutcomeEnum;
use Throwable;

/**
 * The result of a seal of an authorization code kept in the protocol cache only
 * (AuthCodeRepository::sealAuthCode()): what it confirmed, and the fault which kept it from confirming more, for a
 * claim which failed, an entry which could not be read again, or a write which could not be confirmed.
 */
class AuthCodeSeal
{
    public function __construct(
        public readonly AuthCodeSealOutcomeEnum $outcome,
        public readonly ?Throwable $fault = null,
    ) {
    }
}
