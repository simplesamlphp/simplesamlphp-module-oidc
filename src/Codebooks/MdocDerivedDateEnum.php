<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Codebooks;

/**
 * The dates of an mdoc credential itself which can be the value of one of its data elements.
 */
enum MdocDerivedDateEnum
{
    /** The moment the credential is valid from. */
    case ValidFrom;

    /** The moment the credential is valid until. */
    case ValidUntil;
}
