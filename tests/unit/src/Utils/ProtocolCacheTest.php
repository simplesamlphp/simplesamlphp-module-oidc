<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\Module\oidc\Utils\ProtocolCache;
use Symfony\Component\Cache\Psr16Cache;

#[CoversClass(ProtocolCache::class)]
class ProtocolCacheTest extends TestCase
{
    protected FaultyArrayAdapter $adapter;

    protected function setUp(): void
    {
        $this->adapter = new FaultyArrayAdapter();
    }

    protected function sut(): ProtocolCache
    {
        return new ProtocolCache(new Psr16Cache($this->adapter));
    }

    public static function valueProvider(): array
    {
        return [
            'string' => ['clean'],
            'array' => [['id' => 'abc', 'is_revoked' => false, 'cache_only' => true, 'scopes' => '["openid"]']],
        ];
    }

    #[DataProvider('valueProvider')]
    public function testSetCheckedStoresAndConfirmsTheValue(mixed $value): void
    {
        $sut = $this->sut();

        $sut->setChecked($value, 60, 'key', 'element');

        $this->assertSame($value, $sut->get(null, 'key', 'element'));
        $this->assertSame([ProtocolCache::keyFor('key', 'element')], $this->adapter->savedKeys);
    }

    public function testSetCheckedThrowsWhenTheWriteIsRefused(): void
    {
        $this->adapter->refuseWrites = true;

        try {
            $this->sut()->setChecked('clean', 60, 'key');
            $this->fail('A refused write was confirmed.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }
    }

    public function testSetCheckedThrowsWhenTheWriteAnswersTrueWithoutLanding(): void
    {
        $this->adapter->dropWrites = true;

        $this->expectException(OidcServerException::class);

        $this->sut()->setChecked('clean', 60, 'key');
    }

    public function testSetCheckedThrowsWhenTheReadBackMisses(): void
    {
        $this->adapter->missReads = true;

        $this->expectException(OidcServerException::class);

        $this->sut()->setChecked('clean', 60, 'key');
    }

    public function testSetCheckedThrowsWhenTheReadBackDiffers(): void
    {
        $this->adapter->readFilter = fn(string $key, mixed $value): string => 'replayed';

        $this->expectException(OidcServerException::class);

        $this->sut()->setChecked('clean', 60, 'key');
    }

    public function testSetCheckedThrowsWhenTheReadBackDiffersInType(): void
    {
        $this->adapter->readFilter = fn(string $key, mixed $value): array => ['is_revoked' => 0];

        $this->expectException(OidcServerException::class);

        $this->sut()->setChecked(['is_revoked' => false], 60, 'key');
    }

    public function testSetCheckedThrowsWhenTheWriteLandsAndTheReadBackFails(): void
    {
        $this->adapter->afterSave = function (): void {
            $this->adapter->missReads = true;
        };

        try {
            $this->sut()->setChecked('clean', 60, 'key');
            $this->fail('A write which could not be read back was confirmed.');
        } catch (OidcServerException) {
            // The write landed, and the outcome is unknown to the caller.
        }

        $this->adapter->missReads = false;
        $this->assertSame('clean', $this->sut()->get(null, 'key'));
    }

    public function testSetCheckedWrapsACacheException(): void
    {
        $this->adapter->afterSave = function (): void {
            throw new RuntimeException('backend failure');
        };

        $this->expectException(OidcServerException::class);

        $this->sut()->setChecked('clean', 60, 'key');
    }

    public static function nonPositiveTtlProvider(): array
    {
        return [[0], [-1], [-3600]];
    }

    #[DataProvider('nonPositiveTtlProvider')]
    public function testSetCheckedRefusesATtlNotAboveZeroBeforeWriting(int $ttl): void
    {
        try {
            $this->sut()->setChecked('clean', $ttl, 'key');
            $this->fail('A write with a TTL not above zero was accepted.');
        } catch (OidcServerException) {
            // Expected.
        }

        $this->assertSame([], $this->adapter->savedKeys);
    }

    public function testGetManyAnswersEachEntryUnderItsName(): void
    {
        $sut = $this->sut();
        $sut->set(['a' => 1], 60, 'entry', 'one');
        $sut->set('clean', 60, 'guard', 'one');

        $this->assertSame(
            ['entry' => ['a' => 1], 'guard' => 'clean', 'other' => null],
            $sut->getMany([
                'entry' => ['entry', 'one'],
                'guard' => ['guard', 'one'],
                'other' => ['other'],
            ]),
        );
    }

    public function testGetManyAnswersNullForEveryEntryWhenReadsFail(): void
    {
        $sut = $this->sut();
        $sut->set('clean', 60, 'guard');
        $this->adapter->missReads = true;

        $this->assertSame(['guard' => null], $sut->getMany(['guard' => ['guard']]));
    }
}
