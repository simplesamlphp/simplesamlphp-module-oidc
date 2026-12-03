<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils\LockStoreDoubles;

/**
 * Stands in for Predis\ClientInterface, which is not installed for the tests.
 */
interface PredisClientDouble
{
    public function getConnection(): object;
}
