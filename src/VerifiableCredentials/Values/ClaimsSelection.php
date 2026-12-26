<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\VerifiableCredentials\Values;

/**
 * The claims a wallet asks for in a credential, by the claims descriptions of an authorization detail (OpenID4VCI 1.0
 * Appendix B.1). Each is a claims path pointer, and one marked mandatory is a claim without which the wallet won't
 * accept the credential.
 */
class ClaimsSelection
{
    /**
     * @param list<list<string|int|null>> $optionalPaths
     * @param list<list<string|int|null>> $mandatoryPaths
     */
    public function __construct(
        protected readonly array $optionalPaths,
        protected readonly array $mandatoryPaths,
    ) {
    }


    /**
     * @return list<list<string|int|null>>
     */
    public function getPaths(): array
    {
        return [...$this->mandatoryPaths, ...$this->optionalPaths];
    }


    /**
     * @return list<list<string|int|null>>
     */
    public function getMandatoryPaths(): array
    {
        return $this->mandatoryPaths;
    }


    /**
     * A string which is the same for two selections of the same claims, in whatever order, and for no others.
     */
    public function getFingerprint(): string
    {
        return hash('sha256', serialize([$this->sorted($this->optionalPaths), $this->sorted($this->mandatoryPaths)]));
    }


    /**
     * Whether every claim this one can select, the other one can select too: each path is one of the other's, or leads
     * on from one, where an index is an instance of `null`, which selects every element of an array.
     *
     * The other one's paths are laid out in a tree, one node per path prefix, so that each path is looked up in one
     * pass over it, however many there are: a wallet decides on the number of both.
     */
    public function isWithin(self $other): bool
    {
        // Edges keyed by parent node, kind and value of the component; the root is node 0.
        $childNodes = [];
        $addressedNodes = [];
        $nextNode = 1;

        foreach ($other->getPaths() as $path) {
            $node = 0;

            foreach ($path as $component) {
                $node = $childNodes[$this->edgeOf($node, $component)] ??= $nextNode++;
            }

            $addressedNodes[$node] = true;
        }

        foreach ($this->getPaths() as $path) {
            if (! $this->leadsThrough($path, $childNodes, $addressedNodes)) {
                return false;
            }
        }

        return true;
    }


    /**
     * Whether a path leads to one of the addressed nodes, or through one.
     *
     * @param list<string|int|null> $path
     * @param array<string,int> $childNodes
     * @param array<int,true> $addressedNodes
     */
    protected function leadsThrough(array $path, array $childNodes, array $addressedNodes): bool
    {
        // More than one only where a node is continued by both `null` and an index, which descriptions that do not
        // contradict each other never do (Appendix B.3).
        $nodes = [0];

        foreach ($path as $component) {
            $nextNodes = [];

            foreach ($nodes as $node) {
                $edges = [$this->edgeOf($node, $component)];

                // An index is of one element of those `null` is of. A negative integer is none: in an mdoc it is the
                // key of a map (OpenID4VCI 1.0 Appendix C.2).
                if (is_int($component) && $component >= 0) {
                    $edges[] = $this->edgeOf($node, null);
                }

                foreach ($edges as $edge) {
                    $nextNode = $childNodes[$edge] ?? null;

                    if ($nextNode === null) {
                        continue;
                    }

                    if (isset($addressedNodes[$nextNode])) {
                        return true;
                    }

                    $nextNodes[] = $nextNode;
                }
            }

            if ($nextNodes === []) {
                return false;
            }

            $nodes = $nextNodes;
        }

        return false;
    }


    /**
     * The kind is a part of it, since "0" names a member of an object, and 0 an element of an array.
     */
    protected function edgeOf(int $node, string|int|null $component): string
    {
        $kind = match (true) {
            is_string($component) => 'member',
            $component === null => 'all',
            default => 'index',
        };

        return $node . "\x00" . $kind . "\x00" . (string)$component;
    }


    /**
     * The paths as strings which tell their components' types apart.
     *
     * @param list<list<string|int|null>> $paths
     * @return list<string>
     */
    protected function sorted(array $paths): array
    {
        $serialized = array_map(serialize(...), $paths);
        sort($serialized, SORT_STRING);

        return $serialized;
    }
}
