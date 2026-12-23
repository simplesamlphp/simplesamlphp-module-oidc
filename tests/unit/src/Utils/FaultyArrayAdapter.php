<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Utils;

use Closure;
use Psr\Cache\CacheItemInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\CacheItem;

/**
 * An array adapter whose writes, reads and deletions can be made to fail the way a real backend's do behind a Symfony
 * adapter: a write answering false, a write answering true without landing, a read which misses or answers another
 * value, a deletion answering false, a deletion answering true without deleting. Values are stored serialized, as a
 * real backend stores them.
 */
class FaultyArrayAdapter extends ArrayAdapter
{
    /** Saves answer false and store nothing. */
    public bool $refuseWrites = false;

    /** Saves answer true and store nothing. */
    public bool $dropWrites = false;

    /** Reads miss. */
    public bool $missReads = false;

    /** Called with the item's key after each save which stored it. */
    public ?Closure $afterSave = null;

    /** Given the key and the stored value, answers the value a read returns instead. */
    public ?Closure $readFilter = null;

    /** Called with the key before each read. */
    public ?Closure $beforeRead = null;

    /** @var list<string> Keys of the saves which stored a value, in order. */
    public array $savedKeys = [];

    /**
     * Given the key of each deletion, answers whether to refuse it: the deletion then answers false and deletes
     * nothing. It may throw instead, as a backend may.
     */
    public ?Closure $refuseDeletion = null;

    /** Deletions not refused answer true and delete nothing, as an adapter swallowing its backend's failure does. */
    public bool $dropDeletions = false;

    /** @var list<string> Keys of the deletions asked for, refused ones included, in order. */
    public array $deletionKeys = [];


    public function save(CacheItemInterface $item): bool
    {
        if ($this->refuseWrites) {
            return false;
        }

        if ($this->dropWrites) {
            return true;
        }

        $isSaved = parent::save($item);

        if ($isSaved) {
            $this->savedKeys[] = $item->getKey();

            if ($this->afterSave !== null) {
                ($this->afterSave)($item->getKey());
            }
        }

        return $isSaved;
    }


    public function deleteItem(mixed $key): bool
    {
        $this->deletionKeys[] = (string)$key;

        if ($this->refuseDeletion !== null && ($this->refuseDeletion)((string)$key) === true) {
            return false;
        }

        if ($this->dropDeletions) {
            return true;
        }

        return parent::deleteItem($key);
    }


    public function getItem(mixed $key): CacheItem
    {
        if ($this->beforeRead !== null) {
            ($this->beforeRead)((string)$key);
        }

        if ($this->missReads) {
            return parent::getItem('missing.' . (string)$key);
        }

        $item = parent::getItem($key);

        if ($this->readFilter !== null && $item->isHit()) {
            $filtered = ($this->readFilter)((string)$key, $item->get());
            $item->set($filtered);
        }

        return $item;
    }


    public function getItems(array $keys = []): iterable
    {
        $items = [];
        foreach ($keys as $key) {
            $item = $this->getItem($key);
            if ($item->getKey() === $key) {
                $items[$key] = $item;
            }
        }

        return $items;
    }
}
