<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Helpers;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;

class DateTime
{
    /**
     * Margin for a daylight-saving shift, which is two hours at most (Antarctica/Troll). Of an interval written as an
     * ISO 8601 duration, only days, months and years shift: PHP adds its hours, minutes and seconds as elapsed time,
     * across a change too.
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
     * An upper bound, in seconds, of the time the interval spans when it is added to a moment in a time zone: a year
     * counts 366 days and a month 31, and a daylight-saving margin is added, since days, months and years are added
     * on the wall clock. The margin covers a change of the zone's offset by up to three hours, as every
     * daylight-saving change is, but not a zone moving across the date line: P1D added at noon on 30 September 1969
     * in Pacific/Kwajalein spans 47 hours. A calendar interval spans a different number of seconds depending on when
     * it is added (31 January plus P1M is 3 March, 1 February plus P1M is 1 March), so its exact length can not be
     * known in advance. The hours, minutes and seconds of an interval written as an ISO 8601 duration are added as
     * elapsed time, so one of those only is bounded by its own length, with no margin.
     *
     * For an interval from DateTime::diff() the components are counted too, since its total of days holds only
     * between the two moments it was taken from, and the margin is always added: PHP adds even its hours, minutes and
     * seconds on the wall clock.
     *
     * An interval from DateInterval::createFromDateString() is refused. PHP reads its units as components but adds
     * them on the wall clock, and a relative one spans more than its components count: "3 weekdays" has none, and
     * spans up to five days.
     *
     * @throws \InvalidArgumentException For an interval from a date string.
     */
    public function getMaxSecondsOf(DateInterval $interval): int
    {
        // Only the object's properties tell such an interval: PHP 8.3 answers no "from_string" read directly.
        if ((get_object_vars($interval)['from_string'] ?? false) === true) {
            throw new InvalidArgumentException('An interval from a date string has no upper bound to compute.');
        }

        $days = $interval->y * 366 + $interval->m * 31 + $interval->d;
        $seconds = $interval->h * 3600 + $interval->i * 60 + $interval->s + (int)ceil($interval->f);
        $margin = $days === 0 && $interval->days === false ? 0 : self::DAYLIGHT_SAVING_MARGIN_SECONDS;

        return $days * 86400 + $seconds + $margin;
    }


    /**
     * The moment rounded down to a whole multiple of the granularity since the Unix epoch, so to a UTC
     * boundary whatever the moment's timezone, which is kept. Counted in whole seconds, the precision of a
     * JWT time claim, so the result carries no fraction of a second. A granularity of no time leaves the
     * moment as it is, fraction included.
     *
     * @throws \InvalidArgumentException For a granularity in months or years.
     */
    public function floorTo(DateTimeImmutable $moment, DateInterval $granularity): DateTimeImmutable
    {
        $seconds = $this->granularityInSeconds($granularity);
        if ($seconds === 0) {
            return $moment;
        }

        $timestamp = $moment->getTimestamp();

        return $moment->setTimestamp($timestamp - $this->remainder($timestamp, $seconds));
    }


    /**
     * The moment rounded up to a whole multiple of the granularity since the Unix epoch, the counterpart
     * of floorTo(). A moment on a boundary stays on it, while one a fraction of a second past a boundary is
     * past it and goes to the next. A granularity of no time leaves the moment as it is.
     *
     * @throws \InvalidArgumentException For a granularity in months or years.
     */
    public function ceilTo(DateTimeImmutable $moment, DateInterval $granularity): DateTimeImmutable
    {
        $seconds = $this->granularityInSeconds($granularity);
        if ($seconds === 0) {
            return $moment;
        }

        // getTimestamp() drops the fraction, which would round a moment just past a boundary down onto it.
        $timestamp = $moment->getTimestamp() + ($moment->format('u') === '000000' ? 0 : 1);
        $remainder = $this->remainder($timestamp, $seconds);

        return $moment->setTimestamp($remainder === 0 ? $timestamp : $timestamp - $remainder + $seconds);
    }


    /**
     * @throws \InvalidArgumentException
     */
    protected function granularityInSeconds(DateInterval $granularity): int
    {
        if ($granularity->y !== 0 || $granularity->m !== 0) {
            throw new InvalidArgumentException('A month or a year has no fixed length to round on.');
        }

        // DateInterval keeps each field as it was given (PT90M has 90 minutes, P1W has 7 days), so the
        // fields add up to the length whatever their size.
        return $granularity->d * 86400 + $granularity->h * 3600 + $granularity->i * 60 + $granularity->s;
    }


    /**
     * The remainder counted forward from the boundary below, which `%` alone does not give for a moment
     * before the epoch.
     */
    protected function remainder(int $timestamp, int $seconds): int
    {
        return (($timestamp % $seconds) + $seconds) % $seconds;
    }
}
