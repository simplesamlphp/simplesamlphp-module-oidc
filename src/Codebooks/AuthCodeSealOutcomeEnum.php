<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Codebooks;

/**
 * What a seal of an authorization code kept in the protocol cache only confirmed
 * (AuthCodeRepository::sealAuthCode()). Each case names what was confirmed, not what happened: a claim or a write
 * which failed may have landed, and a claim refused as held by another request proves no other claimant.
 */
enum AuthCodeSealOutcomeEnum
{
    /** No entry was found before the claim, or none whose expiry could be read: nothing was claimed. */
    case EntryMissing;

    /** The entry was found consumed already before the claim: nothing was claimed. */
    case AlreadyConsumed;

    /**
     * The lock store refused the claim as held by another request, which a Memcached lock store also reports for
     * a claim it refused for another reason: nothing was written.
     */
    case ClaimLost;

    /** The lock store failed: the claim may or may not have landed, and nothing was written. */
    case ClaimFailed;

    /** The code was claimed, and its entry was gone when it was read again: nothing was written. */
    case ClaimedEntryMissing;

    /** The code was claimed, and its entry was found consumed when it was read again: it was left as it is. */
    case ClaimedFoundConsumed;

    /** The code was claimed, and its consumed entry was written, but the write could not be confirmed. */
    case ClaimedUnconfirmed;

    /** The code was claimed, and its consumed entry was written and confirmed. */
    case Sealed;


    /**
     * Whether this request took the code's claim, which alone stops another request from consuming the code, for as
     * long as the lock store keeps the claim.
     */
    public function isClaimTaken(): bool
    {
        return in_array(
            $this,
            [self::ClaimedEntryMissing, self::ClaimedFoundConsumed, self::ClaimedUnconfirmed, self::Sealed],
            true,
        );
    }
}
