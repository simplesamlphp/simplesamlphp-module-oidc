<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Helpers;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Module\oidc\Helpers\DateTime;

#[CoversClass(DateTime::class)]
class DateTimeTest extends TestCase
{
    protected function sut(): DateTime
    {
        return new DateTime();
    }

    public function testCanGetUtc(): void
    {
        $this->assertInstanceOf(\DateTimeImmutable::class, $this->sut()->getUtc());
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

    public function testMaxSecondsOfAFixedIntervalAddsTheDaylightSavingMargin(): void
    {
        $this->assertSame(600 + 3 * 3600, $this->sut()->getMaxSecondsOf(new DateInterval('PT10M')));
        $this->assertSame(
            366 * 86400 + 31 * 86400 + 2 * 86400 + 3 * 3600 + 4 * 60 + 5 + 3 * 3600,
            $this->sut()->getMaxSecondsOf(new DateInterval('P1Y1M2DT3H4M5S')),
        );
    }

    public function testMaxSecondsOfAnIntervalFromADifferenceUsesItsDays(): void
    {
        $interval = (new DateTimeImmutable('2027-01-01 00:00:00', new DateTimeZone('UTC')))
            ->diff(new DateTimeImmutable('2027-03-01 01:00:00', new DateTimeZone('UTC')));

        $this->assertSame(59 * 86400 + 3600 + 3 * 3600, $this->sut()->getMaxSecondsOf($interval));
    }

    /**
     * Calendar intervals across month ends and daylight-saving changes, in UTC, west of UTC, and in a zone with a
     * two-hour shift.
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
