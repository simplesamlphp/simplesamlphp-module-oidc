<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\VerifiableCredentials;

use DateInterval;
use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;
use Iterator;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\oidc\Helpers;
use SimpleSAML\Module\oidc\Helpers\DateTime;
use SimpleSAML\Module\oidc\ModuleConfig;
use SimpleSAML\Module\oidc\VerifiableCredentials\MdocValidityCalculator;
use SimpleSAML\Module\oidc\VerifiableCredentials\Values\VciCertificateChain;
use SimpleSAML\OpenID\VerifiableCredentials\Mdoc\ValidityInfo;

#[CoversClass(MdocValidityCalculator::class)]
#[AllowMockObjectsWithoutExpectations]
class MdocValidityCalculatorTest extends TestCase
{
    protected const string LONG_AGO = '2020-01-01T00:00:00Z';

    protected const string FAR_AHEAD = '2040-01-01T00:00:00Z';


    protected function sut(string $now, string $granularity = 'P1D', ?string $ttl = 'P30D'): MdocValidityCalculator
    {
        $moduleConfigMock = $this->createMock(ModuleConfig::class);
        $moduleConfigMock->method('getVciTimeClaimGranularity')->willReturn(new DateInterval($granularity));
        $moduleConfigMock->method('getVciCredentialTtlFor')->willReturnCallback(
            static fn(string $id): ?DateInterval => $id === 'Mdoc' && $ttl !== null ? new DateInterval($ttl) : null,
        );
        $helpersMock = $this->createMock(Helpers::class);
        $helpersMock->method('dateTime')->willReturn(new class ($now) extends DateTime {
            public function __construct(protected readonly string $now)
            {
            }


            public function getUtc(string $time = 'now'): DateTimeImmutable
            {
                return new DateTimeImmutable($time === 'now' ? $this->now : $time, new DateTimeZone('UTC'));
            }
        });

        return new MdocValidityCalculator($moduleConfigMock, $helpersMock);
    }


    protected function chain(
        string $notBefore = self::LONG_AGO,
        string $notAfter = self::FAR_AHEAD,
    ): VciCertificateChain {
        $chainMock = $this->createMock(VciCertificateChain::class);
        $chainMock->method('getLatestNotBefore')->willReturn((new DateTimeImmutable($notBefore))->getTimestamp());
        $chainMock->method('getEarliestNotAfter')->willReturn((new DateTimeImmutable($notAfter))->getTimestamp());

        return $chainMock;
    }


    /**
     * @param list<string> $expected
     */
    protected function assertTimes(array $expected, ValidityInfo $validityInfo): void
    {
        $this->assertSame($expected, array_map(
            static fn(DateTimeInterface $dateTime): string => $dateTime->format('Y-m-d\TH:i:sp'),
            [$validityInfo->getSigned(), $validityInfo->getValidFrom(), $validityInfo->getValidUntil()],
        ));
    }


    #[DataProvider('timesProvider')]
    public function testStatesTheTimesOfThePeriodTheRequestFallsIn(
        string $now,
        string $granularity,
        string $ttl,
        string $validFrom,
        string $validUntil,
    ): void {
        $this->assertTimes(
            [$validFrom, $validFrom, $validUntil],
            $this->sut($now, $granularity, $ttl)->calculate('Mdoc', $this->chain()),
        );
    }


    public static function timesProvider(): Iterator
    {
        $day = ['P1D', 'P30D', '2026-12-26T00:00:00Z', '2027-01-26T00:00:00Z'];

        yield 'the first second of a day' => ['2026-12-26T00:00:00Z', ...$day];
        yield 'the second one' => ['2026-12-26T00:00:01.5Z', ...$day];
        yield 'the last one' => ['2026-12-26T23:59:59.999Z', ...$day];
        yield 'no rounding' => [
            '2026-12-26T14:58:17.25Z',
            'PT0S',
            'P1D',
            '2026-12-26T14:58:17Z',
            '2026-12-27T14:58:17Z',
        ];
        yield 'an hour' => [
            '2026-12-26T10:30:00Z',
            'PT1H',
            'P1D',
            '2026-12-26T10:00:00Z',
            '2026-12-27T11:00:00Z',
        ];
        yield 'a lifetime shorter than the period' => [
            '2026-01-30T00:01:00Z',
            'P1D',
            'PT1H',
            '2026-01-30T00:00:00Z',
            '2026-02-01T00:00:00Z',
        ];
        // A month from 31 January is 3 March, and one from 1 February is 1 March. Both days are in the period.
        $overTheEndOfAMonth = ['P2D', 'P1M', '2026-01-31T00:00:00Z', '2026-03-04T00:00:00Z'];
        yield 'a month, before the end of one' => ['2026-01-31T12:00:00Z', ...$overTheEndOfAMonth];
        yield 'a month, after the end of one' => ['2026-02-01T12:00:00Z', ...$overTheEndOfAMonth];
        yield 'a month, from the first day of one' => [
            '2026-02-01T12:00:00Z',
            'P1D',
            'P1M',
            '2026-02-01T00:00:00Z',
            '2026-03-02T00:00:00Z',
        ];
        yield 'a month, in minutes which are not whole hours' => [
            '2026-02-01T00:01:00Z',
            'PT7M',
            'P1M',
            '2026-01-31T23:59:00Z',
            // The first multiple of seven minutes after 3 March.
            '2026-03-04T00:05:00Z',
        ];
        // So are a year from 29 February and one from 1 March, both 1 March, but not at the same time of the day.
        yield 'a year, over the end of a leap day' => [
            '2028-03-01T00:01:00Z',
            'PT7M',
            'P1Y',
            '2028-02-29T23:58:00Z',
            '2029-03-02T00:02:00Z',
        ];
    }


    /**
     * What is looked at of a period is enough: no second of it has a later expiry than what is found. All the ends of
     * its days are tried here.
     */
    #[DataProvider('longPeriodProvider')]
    public function testCountsTheLifetimeFromTheMomentOfThePeriodWhichGivesTheLatestEnd(
        string $now,
        string $granularity,
        string $ttl,
    ): void {
        $sut = $this->sut($now, $granularity, $ttl);
        $validityInfo = $sut->calculate('Mdoc', $this->chain('1900-01-01T00:00:00Z', '2200-01-01T00:00:00Z'));
        $dateTime = new DateTime();
        $end = DateTimeImmutable::createFromInterface($validityInfo->getValidFrom())->setTimezone(
            new DateTimeZone('UTC'),
        );
        $nextPeriodStart = $end->add(new DateInterval($granularity));
        $latest = $end;

        for ($day = $end->setTime(23, 59, 59); $day < $nextPeriodStart; $day = $day->modify('+1 day')) {
            $latest = max($latest, $day->add(new DateInterval($ttl)));
        }

        $this->assertSame(
            $dateTime->ceilTo($latest, new DateInterval($granularity))->getTimestamp(),
            $validityInfo->getValidUntil()->getTimestamp(),
        );
    }


    public static function longPeriodProvider(): Iterator
    {
        foreach (['2026-01-31', '2026-02-28', '2028-02-29', '2026-05-31', '2026-12-31'] as $day) {
            foreach (['P2D', 'P7D', 'P40D', 'P366D'] as $granularity) {
                foreach (['P1M', 'P1M1D', 'P1Y', 'P1Y1M', 'P30D'] as $ttl) {
                    yield "$day, $granularity, $ttl" => [$day . 'T12:00:00Z', $granularity, $ttl];
                }
            }
        }
    }


    #[DataProvider('certificateProvider')]
    public function testStaysWithinTheValidityOfTheCertificates(
        string $notBefore,
        string $notAfter,
        string $validFrom,
        string $validUntil,
    ): void {
        foreach (['2026-12-26T14:58:17Z', '2026-12-26T23:59:59Z'] as $now) {
            $this->assertTimes(
                [$validFrom, $validFrom, $validUntil],
                $this->sut($now)->calculate('Mdoc', $this->chain($notBefore, $notAfter)),
            );
        }
    }


    public static function certificateProvider(): Iterator
    {
        $today = '2026-12-26T00:00:00Z';
        $inAMonth = '2027-01-26T00:00:00Z';

        yield 'one from today on' => ['2026-12-26T09:00:01Z', self::FAR_AHEAD, '2026-12-26T09:00:01Z', $inAMonth];
        yield 'one from midnight on' => [$today, self::FAR_AHEAD, $today, $inAMonth];
        yield 'one which ends with the credential' => [self::LONG_AGO, $inAMonth, $today, $inAMonth];
        yield 'one which ends before it, rounded' => [
            self::LONG_AGO,
            '2027-01-25T23:59:59Z',
            $today,
            '2027-01-25T00:00:00Z',
        ];
        yield 'one which leaves the whole next day' => [
            self::LONG_AGO,
            '2026-12-28T00:00:00Z',
            $today,
            '2026-12-28T00:00:00Z',
        ];
        yield 'one which leaves the whole next day and some of another' => [
            self::LONG_AGO,
            '2026-12-28T12:00:00Z',
            $today,
            '2026-12-28T00:00:00Z',
        ];
        yield 'one which does not leave the whole next day' => [
            self::LONG_AGO,
            '2026-12-27T23:59:59Z',
            $today,
            '2026-12-27T23:59:59Z',
        ];
    }


    #[DataProvider('invalidCertificateProvider')]
    public function testRefusesCertificatesWhichAreNotValidNow(string $notBefore, string $notAfter): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage('A certificate of the active mdoc document signer is not valid for long enough');

        $this->sut('2026-12-26T14:58:17Z')->calculate('Mdoc', $this->chain($notBefore, $notAfter));
    }


    public static function invalidCertificateProvider(): Iterator
    {
        yield 'not yet' => ['2026-12-26T14:58:18Z', self::FAR_AHEAD];
        yield 'for this second only' => [self::LONG_AGO, '2026-12-26T14:58:17Z'];
        yield 'no more' => [self::LONG_AGO, '2026-12-26T14:58:16Z'];
    }


    public function testRefusesAConfigurationWithoutALifetime(): void
    {
        $this->expectException(ConfigurationError::class);
        $this->expectExceptionMessage(
            'The credential configuration "Mdoc" has no lifetime under "vci_credential_ttls"',
        );

        $this->sut('2026-12-26T14:58:17Z', ttl: null)->calculate('Mdoc', $this->chain());
    }


    public function testTellsWhetherCredentialsCanStillBeHandedOut(): void
    {
        $validityInfo = $this->sut('2026-12-26T14:58:17Z')->calculate(
            'Mdoc',
            $this->chain(notAfter: '2026-12-26T14:58:20Z'),
        );
        $this->sut('2026-12-26T14:58:19.9Z')->enforceStillValid($validityInfo);

        $this->expectException(ConfigurationError::class);

        $this->sut('2026-12-26T14:58:20Z')->enforceStillValid($validityInfo);
    }
}
