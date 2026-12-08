<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Helpers;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Helpers\DateTime;

#[CoversClass(DateTime::class)]
#[AllowMockObjectsWithoutExpectations]
class DateTimeTest extends TestCase
{
    protected function sut(): DateTime
    {
        return new DateTime();
    }


    public function testCanGetUtc(): void
    {
        $this->assertInstanceOf(DateTimeImmutable::class, $this->sut()->getUtc());
        $this->assertSame(
            'UTC',
            $this->sut()->getUtc()->getTimezone()->getName(),
        );
    }


    public function testCanGetFromTimestamp(): void
    {
        $timestamp = (new DateTimeImmutable())->getTimestamp();

        $this->assertSame(
            $timestamp,
            $this->sut()->getFromTimestamp($timestamp)->getTimestamp(),
        );
    }


    public function testCanGetSecondsToExpirationTime(): void
    {
        $expirationTime = (new DateTimeImmutable())->getTimestamp() + 60;

        $this->assertSame(
            60,
            $this->sut()->getSecondsToExpirationTime($expirationTime),
        );
    }


    /**
     * The boundaries are counted from the epoch, so they fall on UTC midnight and UTC hours whatever the
     * moment's timezone, and the moment keeps its timezone.
     */
    #[DataProvider('roundingProvider')]
    public function testRoundsToUtcBoundariesKeepingTheTimezone(
        string $granularity,
        string $roundedDown,
        string $roundedUp,
    ): void {
        $moment = new DateTimeImmutable('2026-10-02T14:37:21.5+02:00');

        $interval = new DateInterval($granularity);

        $this->assertSame($roundedDown, $this->sut()->floorTo($moment, $interval)->format('c'));
        $this->assertSame($roundedUp, $this->sut()->ceilTo($moment, $interval)->format('c'));
    }


    /**
     * @return array<string,array{0: string, 1: string, 2: string}>
     */
    public static function roundingProvider(): array
    {
        return [
            'a day' => ['P1D', '2026-10-02T02:00:00+02:00', '2026-10-03T02:00:00+02:00'],
            'an hour' => ['PT1H', '2026-10-02T14:00:00+02:00', '2026-10-02T15:00:00+02:00'],
            // Counted from the epoch, not from the hour: 12:00 and 13:30 UTC are multiples of ninety minutes.
            'ninety minutes' => ['PT90M', '2026-10-02T14:00:00+02:00', '2026-10-02T15:30:00+02:00'],
            // The epoch began on a Thursday, so a week does too.
            'a week' => ['P1W', '2026-10-01T02:00:00+02:00', '2026-10-08T02:00:00+02:00'],
        ];
    }


    public function testAMomentOnABoundaryStaysOnIt(): void
    {
        $moment = new DateTimeImmutable('2026-10-02T00:00:00+00:00');
        $day = new DateInterval('P1D');

        $this->assertSame('2026-10-02T00:00:00+00:00', $this->sut()->floorTo($moment, $day)->format('c'));
        $this->assertSame('2026-10-02T00:00:00+00:00', $this->sut()->ceilTo($moment, $day)->format('c'));
    }


    /**
     * A JWT time claim has no fraction of a second, but the moment rounded may: one half a second past a
     * boundary is rounded down onto it and up to the next, so that rounding up never lands before the
     * moment, at whatever granularity.
     */
    #[DataProvider('fractionPastABoundaryProvider')]
    public function testAFractionOfASecondPastABoundaryRoundsUpToTheNext(
        string $granularity,
        string $roundedDown,
        string $roundedUp,
    ): void {
        $moment = new DateTimeImmutable('2026-10-02T00:00:00.5+00:00');
        $interval = new DateInterval($granularity);

        $this->assertSame($roundedDown, $this->sut()->floorTo($moment, $interval)->format('Y-m-d\TH:i:s.uP'));
        $this->assertSame($roundedUp, $this->sut()->ceilTo($moment, $interval)->format('Y-m-d\TH:i:s.uP'));
    }


    /**
     * @return array<string,array{0: string, 1: string, 2: string}>
     */
    public static function fractionPastABoundaryProvider(): array
    {
        return [
            'a second' => ['PT1S', '2026-10-02T00:00:00.000000+00:00', '2026-10-02T00:00:01.000000+00:00'],
            'a day' => ['P1D', '2026-10-02T00:00:00.000000+00:00', '2026-10-03T00:00:00.000000+00:00'],
        ];
    }


    /**
     * The remainder is counted forward from the boundary below even for a moment before the epoch, where
     * `%` alone would count it towards zero and round the wrong way.
     */
    public function testRoundsAMomentBeforeTheEpoch(): void
    {
        $moment = new DateTimeImmutable('1969-12-31T23:30:00+00:00');
        $hour = new DateInterval('PT1H');

        $this->assertSame('1969-12-31T23:00:00+00:00', $this->sut()->floorTo($moment, $hour)->format('c'));
        $this->assertSame('1970-01-01T00:00:00+00:00', $this->sut()->ceilTo($moment, $hour)->format('c'));
    }


    public function testNoTimeAtAllLeavesTheMomentAsItIs(): void
    {
        $moment = new DateTimeImmutable('2026-10-02T14:37:21.5+02:00');

        $this->assertSame($moment, $this->sut()->floorTo($moment, new DateInterval('PT0S')));
        $this->assertSame($moment, $this->sut()->ceilTo($moment, new DateInterval('PT0S')));
    }


    #[DataProvider('granularityWithoutFixedLengthProvider')]
    public function testRefusesAGranularityWithoutAFixedLength(string $granularity): void
    {
        $moment = new DateTimeImmutable('2026-10-02T14:37:21+02:00');

        $this->expectException(InvalidArgumentException::class);

        $this->sut()->floorTo($moment, new DateInterval($granularity));
    }


    /**
     * @return array<string,array{0: string}>
     */
    public static function granularityWithoutFixedLengthProvider(): array
    {
        return [
            'a month' => ['P1M'],
            'a year' => ['P1Y'],
        ];
    }


    public function testMaxSecondsOfAddsTheDaylightSavingMarginToDaysMonthsAndYearsOnly(): void
    {
        $this->assertSame(600, $this->sut()->getMaxSecondsOf(new DateInterval('PT10M')));
        $this->assertSame(26 * 3600, $this->sut()->getMaxSecondsOf(new DateInterval('PT26H')));
        $this->assertSame(7 * 86400 + 3 * 3600, $this->sut()->getMaxSecondsOf(new DateInterval('P1W')));
        $this->assertSame(31 * 86400 + 3 * 3600, $this->sut()->getMaxSecondsOf(new DateInterval('P1M')));
        $this->assertSame(366 * 86400 + 3 * 3600, $this->sut()->getMaxSecondsOf(new DateInterval('P1Y')));
        $this->assertSame(
            366 * 86400 + 31 * 86400 + 2 * 86400 + 3 * 3600 + 4 * 60 + 5 + 3 * 3600,
            $this->sut()->getMaxSecondsOf(new DateInterval('P1Y1M2DT3H4M5S')),
        );
    }


    /**
     * Five minutes before each change, given in UTC, in a zone east of UTC, in one west of it, and in one with a
     * two-hour shift.
     *
     * @return array<string,array{0: string, 1: string, 2: string}>
     */
    public static function timeOnlyIntervalAcrossAChangeProvider(): array
    {
        $cases = [];
        $changes = [
            'Zagreb spring' => ['2027-03-28 00:55:00', 'Europe/Zagreb'],
            'Zagreb autumn' => ['2027-10-31 00:55:00', 'Europe/Zagreb'],
            'New York spring' => ['2027-03-14 06:55:00', 'America/New_York'],
            'New York autumn' => ['2027-11-07 05:55:00', 'America/New_York'],
            'Troll spring' => ['2027-03-28 00:55:00', 'Antarctica/Troll'],
            'Troll autumn' => ['2027-10-31 00:55:00', 'Antarctica/Troll'],
        ];

        foreach ($changes as $changeName => [$start, $zone]) {
            foreach (['PT10M', 'PT1H30M', 'PT3H', 'PT24H'] as $interval) {
                $cases["$interval across $changeName"] = [$interval, $start, $zone];
            }
        }

        return $cases;
    }


    /**
     * PHP adds hours, minutes and seconds as elapsed time, across a daylight-saving change too, so the bound of an
     * interval of those only is its own length.
     */
    #[DataProvider('timeOnlyIntervalAcrossAChangeProvider')]
    public function testMaxSecondsOfATimeOnlyIntervalIsItsLengthAcrossAChange(
        string $interval,
        string $utcStart,
        string $zone,
    ): void {
        $start = (new DateTimeImmutable($utcStart, new DateTimeZone('UTC')))->setTimezone(new DateTimeZone($zone));
        $end = $start->add(new DateInterval($interval));

        $this->assertNotSame($start->getOffset(), $end->getOffset(), 'The interval does not cross the change.');
        $this->assertSame(
            $end->getTimestamp() - $start->getTimestamp(),
            $this->sut()->getMaxSecondsOf(new DateInterval($interval)),
        );
    }


    /**
     * PHP adds the hours of an interval from DateTime::diff() on the wall clock: an hour added five minutes before
     * Zagreb's autumn change spans two.
     */
    public function testMaxSecondsOfATimeOnlyIntervalFromADifferenceKeepsTheMargin(): void
    {
        $utc = new DateTimeZone('UTC');
        $interval = (new DateTimeImmutable('2027-01-01 00:00:00', $utc))
            ->diff(new DateTimeImmutable('2027-01-01 01:00:00', $utc));
        $start = (new DateTimeImmutable('2027-10-31 00:55:00', $utc))->setTimezone(new DateTimeZone('Europe/Zagreb'));
        $span = $start->add($interval)->getTimestamp() - $start->getTimestamp();

        $this->assertSame(2 * 3600, $span);
        $this->assertSame(3600 + 3 * 3600, $this->sut()->getMaxSecondsOf($interval));
    }


    /**
     * The difference spans 59 days and an hour between its own moments, but two months and an hour added on
     * 1 July: 62 days and an hour.
     */
    public function testMaxSecondsOfAnIntervalFromADifferenceBoundsItWhereverItIsAdded(): void
    {
        $utc = new DateTimeZone('UTC');
        $interval = (new DateTimeImmutable('2027-01-01 00:00:00', $utc))
            ->diff(new DateTimeImmutable('2027-03-01 01:00:00', $utc));
        $julyFirst = new DateTimeImmutable('2027-07-01 00:00:00', $utc);
        $span = $julyFirst->add($interval)->getTimestamp() - $julyFirst->getTimestamp();

        $this->assertSame(62 * 86400 + 3600, $span);
        $this->assertSame(62 * 86400 + 3600 + 3 * 3600, $this->sut()->getMaxSecondsOf($interval));
    }


    /**
     * @return array<string,array{0: string}>
     */
    public static function dateStringProvider(): array
    {
        return [
            'an hour' => ['1 hour'],
            'minutes' => ['10 minutes'],
            'a day' => ['1 day'],
            'relative' => ['3 weekdays'],
        ];
    }


    #[DataProvider('dateStringProvider')]
    public function testMaxSecondsOfAnIntervalFromADateStringIsRefused(string $dateString): void
    {
        $interval = DateInterval::createFromDateString($dateString);
        $this->assertInstanceOf(DateInterval::class, $interval);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('date string');

        $this->sut()->getMaxSecondsOf($interval);
    }


    /**
     * Why such an interval is refused: a date string's hour is added on the wall clock, so that, added half an hour
     * before Zagreb's autumn change, it spans two; three weekdays have no components to count, and span five days
     * from a Friday.
     */
    public function testAnIntervalFromADateStringSpansMoreThanItsComponents(): void
    {
        $utc = new DateTimeZone('UTC');
        $hour = DateInterval::createFromDateString('1 hour');
        $this->assertInstanceOf(DateInterval::class, $hour);
        $start = (new DateTimeImmutable('2027-10-31 00:30:00', $utc))->setTimezone(new DateTimeZone('Europe/Zagreb'));

        $this->assertSame(1, $hour->h);
        $this->assertSame(2 * 3600, $start->add($hour)->getTimestamp() - $start->getTimestamp());

        $weekdays = DateInterval::createFromDateString('3 weekdays');
        $this->assertInstanceOf(DateInterval::class, $weekdays);
        $friday = new DateTimeImmutable('2027-01-29 12:00:00', $utc);

        $components = [$weekdays->y, $weekdays->m, $weekdays->d, $weekdays->h, $weekdays->i, $weekdays->s];

        $this->assertSame([0, 0, 0, 0, 0, 0], $components);
        $this->assertSame(5 * 86400, $friday->add($weekdays)->getTimestamp() - $friday->getTimestamp());
    }


    /**
     * Calendar intervals across month ends and daylight-saving changes, in UTC, west of UTC, and in a zone with a
     * two-hour shift.
     *
     * @return array<string,array{0: string, 1: string, 2: string}>
     */
    public static function calendarIntervalProvider(): array
    {
        $cases = [];
        $starts = [
            'month end' => '2027-01-31 12:00:00',
            'month start' => '2027-02-01 12:00:00',
            'leap day' => '2028-02-29 12:00:00',
            'New York spring' => '2027-03-13 12:00:00',
            'New York autumn' => '2027-11-06 12:00:00',
            'Troll spring' => '2027-03-27 12:00:00',
            'Troll autumn' => '2027-10-30 12:00:00',
            'day before spring change' => '2027-03-28 00:30:00',
        ];

        foreach (['UTC', 'America/New_York', 'Antarctica/Troll'] as $zone) {
            foreach ($starts as $startName => $start) {
                foreach (['P1D', 'P2D', 'P1M', 'P1Y', 'PT24H', 'P1DT1H'] as $interval) {
                    $cases["$interval from $startName in $zone"] = [$interval, $start, $zone];
                }
            }
        }

        return $cases;
    }


    #[DataProvider('calendarIntervalProvider')]
    public function testMaxSecondsOfIsNeverShorterThanTheIntervalAdded(
        string $interval,
        string $start,
        string $zone,
    ): void {
        $startMoment = new DateTimeImmutable($start, new DateTimeZone($zone));
        $span = $startMoment->add(new DateInterval($interval))->getTimestamp() - $startMoment->getTimestamp();

        $this->assertGreaterThanOrEqual($span, $this->sut()->getMaxSecondsOf(new DateInterval($interval)));
    }


    public function testMaxSecondsOfCoversTheLongestDayInAZoneWithATwoHourShift(): void
    {
        // Antarctica/Troll moves from UTC+2 back to UTC+0 on the last Sunday of October: that day lasts 26 hours.
        $start = new DateTimeImmutable('2027-10-31 00:00:00', new DateTimeZone('Antarctica/Troll'));
        $span = $start->add(new DateInterval('P1D'))->getTimestamp() - $start->getTimestamp();

        $this->assertSame(26 * 3600, $span);
        $this->assertGreaterThanOrEqual($span, $this->sut()->getMaxSecondsOf(new DateInterval('P1D')));
    }
}
