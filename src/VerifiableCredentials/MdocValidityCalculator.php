<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials;

use DateInterval;
use DateTimeImmutable;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\OpenID\VerifiableCredentials\Mdoc\ValidityInfo;

/**
 * The times an mdoc credential states: when it was signed, from when it is valid, and until when.
 *
 * They are those of the period of ModuleConfig::OPTION_VCI_TIME_CLAIM_GRANULARITY the request falls in, not of the
 * request: every credential of a configuration issued within one period, under one certificate path, states the same,
 * so that they do not tell which credentials were issued together. Unlike the times of the other formats they have to
 * lie within the validity of the certificates, which bounds them at both ends.
 */
class MdocValidityCalculator
{
    public function __construct(
        protected readonly ModuleConfig $moduleConfig,
        protected readonly Helpers $helpers,
    ) {
    }


    /**
     * It is valid from the start of the period, and for its configured lifetime at least, from whichever moment of the
     * period it is counted, except where a certificate starts or ends before that.
     *
     * @throws \SimpleSAML\Error\ConfigurationError When the configuration has no lifetime, or a certificate is not
     * valid now.
     * @throws \SimpleSAML\OpenID\Exceptions\MdocException
     */
    public function calculate(string $credentialConfigurationId, VciCertificateChain $certificateChain): ValidityInfo
    {
        $ttl = $this->moduleConfig->getVciCredentialTtlFor($credentialConfigurationId);

        if (!$ttl instanceof DateInterval) {
            throw new ConfigurationError(
                sprintf(
                    'The credential configuration "%s" has no lifetime under "%s", which an mdoc needs.',
                    $credentialConfigurationId,
                    ModuleConfig::OPTION_VCI_CREDENTIAL_TTLS,
                ),
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }

        $dateTime = $this->helpers->dateTime();
        $granularity = $this->moduleConfig->getVciTimeClaimGranularity();
        $now = $dateTime->getUtc();
        $periodStart = $dateTime->floorTo($now, $granularity);
        $nextPeriodStart = $periodStart->add($granularity);
        // With no rounding the period is this second.
        $lastSecond = max($periodStart, $nextPeriodStart->modify('-1 second'));

        $notBefore = $dateTime->getFromTimestamp($certificateChain->getLatestNotBefore());
        $notAfter = $dateTime->getFromTimestamp($certificateChain->getEarliestNotAfter());

        $validFrom = max($periodStart, $notBefore);
        $validUntil = $dateTime->ceilTo($this->latestExpiry($periodStart, $lastSecond, $ttl), $granularity);

        if ($notAfter < $validUntil) {
            // Rounded as the other times are, unless that would leave the credentials of this period too little: not
            // even the whole next one.
            $roundedNotAfter = $dateTime->floorTo($notAfter, $granularity);
            $validUntil = $roundedNotAfter >= $nextPeriodStart->add($granularity) ? $roundedNotAfter : $notAfter;
        }

        $this->enforceValidAt($now, $validFrom, $validUntil);

        return ValidityInfo::fromDateTimes($validFrom, $validFrom, $validUntil);
    }


    /**
     * Enforces that credentials with the times given can still be handed out, which signing them may have taken too
     * long for. The certificates are valid for as long as they are.
     *
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    public function enforceStillValid(ValidityInfo $validityInfo): void
    {
        $this->enforceValidAt(
            $this->helpers->dateTime()->getUtc(),
            DateTimeImmutable::createFromInterface($validityInfo->getValidFrom()),
            DateTimeImmutable::createFromInterface($validityInfo->getValidUntil()),
        );
    }


    /**
     * The latest moment the lifetime ends at when it is counted from any second of the period.
     *
     * That is from the last one, but not always for a lifetime with months or years in it: 31 January and one month is
     * 3 March, while 1 February and one month is 1 March. Within a month a later start never ends earlier, and what a
     * month runs over by is three days at most, so of the months before only the end of the last one can end later.
     */
    protected function latestExpiry(
        DateTimeImmutable $firstSecond,
        DateTimeImmutable $lastSecond,
        DateInterval $ttl,
    ): DateTimeImmutable {
        $endOfLastMonth = $lastSecond->modify('last day of last month')->setTime(23, 59, 59);

        return $endOfLastMonth < $firstSecond ?
        $lastSecond->add($ttl) :
        max($lastSecond->add($ttl), $endOfLastMonth->add($ttl));
    }


    /**
     * @throws \SimpleSAML\Error\ConfigurationError
     */
    protected function enforceValidAt(
        DateTimeImmutable $now,
        DateTimeImmutable $validFrom,
        DateTimeImmutable $validUntil,
    ): void {
        if ($now < $validFrom || $validUntil <= $now) {
            throw new ConfigurationError(
                'A certificate of the active mdoc document signer is not valid for long enough to issue credentials.',
                ModuleConfig::DEFAULT_FILE_NAME,
            );
        }
    }
}
