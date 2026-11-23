<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Helpers;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;

class DateTime
{
    /**
     * Margin for a daylight-saving shift, which is two hours at most (Antarctica/Troll).
     */
    final public const int DAYLIGHT_SAVING_MARGIN_SECONDS = 3 * 3600;

    public function getUtc(string $time = 'now'): DateTimeImmutable
    {
        return new DateTimeImmutable($time, new DateTimeZone('UTC'));
    }

    public function getFromTimestamp(int $timestamp): DateTimeImmutable
    {
        return $this->getUtc()->setTimestamp($timestamp);
    }

    public function getSecondsToExpirationTime(int $expirationTime): int
    {
        return $expirationTime - $this->getUtc()->getTimestamp();
    }

    /**
     * An upper bound, in seconds, of the time the interval spans when it is added to any moment in any time zone: a
     * year counts 366 days and a month 31, and a daylight-saving margin is added. A calendar interval spans a
     * different number of seconds depending on when it is added (31 January plus P1M is 3 March, 1 February plus P1M
     * is 1 March), so its exact length can not be known in advance.
     */
    public function getMaxSecondsOf(DateInterval $interval): int
    {
        if ($interval->days === false) {
            $days = $interval->y * 366 + $interval->m * 31 + $interval->d;
        } else {
            $days = $interval->days;
        }

        $seconds = $interval->h * 3600 + $interval->i * 60 + $interval->s + (int)ceil($interval->f);

        return $days * 86400 + $seconds + self::DAYLIGHT_SAVING_MARGIN_SECONDS;
    }
}
