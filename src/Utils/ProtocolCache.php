<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Utils;

use RuntimeException;
use SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException;
use SimpleSAML\OpenID\Decorators\CacheDecorator;
use stdClass;
use Throwable;

class ProtocolCache extends CacheDecorator
{
    /**
     * Writes the value and reads it back, for entries the protocol cache is the only authority on. Symfony cache
     * adapters swallow backend failures, and a write reported as successful may not have landed (a failed Redis
     * pipeline counts as success), so a write counts only once a read answers the same value. The read-back proves
     * the value, not its TTL.
     *
     * The values are arrays or strings of scalars, so a strict comparison is sound.
     *
     * @param int $ttl Seconds; must be above zero, since a save of an already expired item deletes it and reports
     * success.
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the write can not be confirmed; the
     * stored outcome is then unknown.
     */
    public function setChecked(mixed $value, int $ttl, string $keyElement, string ...$keyElements): void
    {
        if ($ttl <= 0) {
            throw OidcServerException::serverError(
                sprintf('Refusing a protocol cache write with a TTL of %d seconds.', $ttl),
            );
        }

        $key = self::keyFor($keyElement, ...$keyElements);
        $missing = new stdClass();

        try {
            $isWritten = $this->cache->set($key, $value, $ttl);
            /** @var mixed $readBack */
            $readBack = $isWritten ? $this->cache->get($key, $missing) : $missing;
        } catch (Throwable $exception) {
            throw OidcServerException::serverError(
                'The protocol cache write failed.',
                $this->withheldCause($exception),
            );
        }

        if ($isWritten !== true) {
            throw OidcServerException::serverError('The protocol cache refused a write.');
        }

        if ($readBack !== $value) {
            throw OidcServerException::serverError('A protocol cache write could not be confirmed.');
        }
    }


    /**
     * Reads several entries in one round trip. Each element of $keys lists the key elements of one entry; the answer
     * has the same array keys, with null for an entry which is missing or could not be read (a Symfony adapter
     * answers a backend failure as a miss).
     *
     * @param array<array-key, non-empty-list<string>> $keys
     * @return array<array-key, mixed>
     * @throws \SimpleSAML\Module\oidc\Server\Exceptions\OidcServerException When the cache throws.
     */
    public function getMany(array $keys): array
    {
        $cacheKeys = array_map(
            static fn(array $keyElements): string => self::keyFor(...$keyElements),
            $keys,
        );

        try {
            $values = $this->cache->getMultiple(array_values(array_unique($cacheKeys)));
            $valuesByCacheKey = is_array($values) ? $values : iterator_to_array($values);
        } catch (Throwable $exception) {
            throw OidcServerException::serverError('The protocol cache read failed.', $this->withheldCause($exception));
        }

        $result = [];
        foreach ($cacheKeys as $name => $cacheKey) {
            /** @psalm-suppress MixedAssignment */
            $result[$name] = $valuesByCacheKey[$cacheKey] ?? null;
        }

        return $result;
    }


    /**
     * A cause naming the failure's class only, for the log, which records a cause's message: a backend's message may
     * quote a value of the adapter's DSN, such as the name of a Redis Sentinel service.
     */
    protected function withheldCause(Throwable $exception): RuntimeException
    {
        return new RuntimeException(sprintf(
            'The protocol cache threw %s; its message is not recorded, since it may quote the DSN.',
            LockStoreResolver::classNameOf($exception),
        ));
    }
}
