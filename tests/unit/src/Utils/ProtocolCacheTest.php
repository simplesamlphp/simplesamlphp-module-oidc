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


    /**
     * The log records the cause's message, and a backend's may quote a value of the adapter's DSN.
     */
    public function testSetCheckedWrapsACacheExceptionNamingItsClassOnly(): void
    {
        $this->adapter->afterSave = function (): void {
            throw new RuntimeException('Failed to retrieve master information from sentinel "s3cr3t-mymaster".');
        };

        try {
            $this->sut()->setChecked('clean', 60, 'key');
            $this->fail('A failing cache write was answered as written.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
            $recorded = [$exception->getMessage(), (string)$exception->getHint()];

            for ($cause = $exception->getPrevious(); $cause !== null; $cause = $cause->getPrevious()) {
                $recorded[] = $cause->getMessage();
            }

            foreach ($recorded as $text) {
                $this->assertStringNotContainsString('s3cr3t-mymaster', $text);
            }

            $this->assertStringContainsString(
                'The protocol cache threw RuntimeException',
                (string)$exception->getPrevious()?->getMessage(),
            );
        }
    }


    public function testDeleteCheckedDeletesTheEntry(): void
    {
        $sut = $this->sut();
        $sut->setChecked('clean', 60, 'key', 'element');

        $sut->deleteChecked('key', 'element');

        $this->assertNull($sut->get(null, 'key', 'element'));
        $this->assertSame([ProtocolCache::keyFor('key', 'element')], $this->adapter->deletionKeys);
    }


    /**
     * A PSR-16 cache answers false only for an error: an entry which is not there is deleted as far as it can tell.
     */
    public function testDeleteCheckedTakesAnEntryWhichIsNotThereAsDeleted(): void
    {
        $this->sut()->deleteChecked('missing');

        $this->assertSame([ProtocolCache::keyFor('missing')], $this->adapter->deletionKeys);
    }


    public function testDeleteCheckedThrowsWhenTheDeletionIsRefused(): void
    {
        $sut = $this->sut();
        $sut->setChecked('clean', 60, 'key');
        $this->adapter->refuseDeletion = static fn(): bool => true;

        try {
            $sut->deleteChecked('key');
            $this->fail('A refused deletion was taken as done.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
        }

        $this->assertSame('clean', $sut->get(null, 'key'));
    }


    /**
     * The log records the cause's message, and a backend's may quote a value of the adapter's DSN.
     */
    public function testDeleteCheckedWrapsACacheExceptionNamingItsClassOnly(): void
    {
        $this->adapter->refuseDeletion = static function (): bool {
            throw new RuntimeException('Failed to retrieve master information from sentinel "s3cr3t-mymaster".');
        };

        try {
            $this->sut()->deleteChecked('key');
            $this->fail('A failing cache deletion was answered as done.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
            $recorded = [$exception->getMessage(), (string)$exception->getHint()];

            for ($cause = $exception->getPrevious(); $cause !== null; $cause = $cause->getPrevious()) {
                $recorded[] = $cause->getMessage();
            }

            foreach ($recorded as $text) {
                $this->assertStringNotContainsString('s3cr3t-mymaster', $text);
            }

            $this->assertStringContainsString(
                'The protocol cache threw RuntimeException',
                (string)$exception->getPrevious()?->getMessage(),
            );
        }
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


    /**
     * A Symfony adapter answers a backend failure as a miss, but one which throws has its message withheld, as a
     * write's is.
     */
    public function testGetManyWrapsACacheExceptionNamingItsClassOnly(): void
    {
        $this->adapter->beforeRead = function (): void {
            throw new RuntimeException('Failed to retrieve master information from sentinel "s3cr3t-mymaster".');
        };

        try {
            $this->sut()->getMany(['guard' => ['guard']]);
            $this->fail('A failing cache read was answered.');
        } catch (OidcServerException $exception) {
            $this->assertSame('server_error', $exception->getErrorType());
            $recorded = [$exception->getMessage(), (string)$exception->getHint()];

            for ($cause = $exception->getPrevious(); $cause !== null; $cause = $cause->getPrevious()) {
                $recorded[] = $cause->getMessage();
            }

            foreach ($recorded as $text) {
                $this->assertStringNotContainsString('s3cr3t-mymaster', $text);
            }

            $this->assertStringContainsString(
                'The protocol cache threw RuntimeException',
                (string)$exception->getPrevious()?->getMessage(),
            );
        }
    }


    public function testGetManyAnswersNullForEveryEntryWhenReadsFail(): void
    {
        $sut = $this->sut();
        $sut->set('clean', 60, 'guard');
        $this->adapter->missReads = true;

        $this->assertSame(['guard' => null], $sut->getMany(['guard' => ['guard']]));
    }
}
