<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Codebooks;

use SimpleSAML\OpenID\Cbor\Values\BooleanValue;
use SimpleSAML\OpenID\Cbor\Values\ByteString;
use SimpleSAML\OpenID\Cbor\Values\CborValueInterface;
use SimpleSAML\OpenID\Cbor\Values\DateTimeValue;
use SimpleSAML\OpenID\Cbor\Values\FullDate;
use SimpleSAML\OpenID\Cbor\Values\IntegerValue;
use SimpleSAML\OpenID\Cbor\Values\TextString;
use SimpleSAML\OpenID\Exceptions\CborException;

/**
 * The types a single value in an mdoc credential can be configured to have, by their names in CDDL (RFC 8610). The
 * value of an attribute is always text, so each type has one form of text it is read from.
 */
enum MdocScalarTypeEnum: string
{
    /** Text, as it is. */
    case Text = 'tstr';

    /** Decimal digits with an optional sign, within the range of a PHP integer. */
    case Integer = 'int';

    /** Exactly `true` or `false`. */
    case Boolean = 'bool';

    /** Octets, in base64url without padding. */
    case Bytes = 'bstr';

    /** A date of the calendar, as YYYY-MM-DD. */
    case FullDate = 'full-date';

    /** An RFC 3339 date and time with an offset and no fraction of a second. It is written in UTC. */
    case DateTime = 'tdate';


    /**
     * The value the text stands for, or null when it is not in the form of the type.
     */
    public function toCborValue(string $text): ?CborValueInterface
    {
        try {
            return match ($this) {
                self::Text => new TextString($text),
                self::Integer => $this->toInteger($text),
                self::Boolean => match ($text) {
                    'true' => new BooleanValue(true),
                    'false' => new BooleanValue(false),
                    default => null,
                },
                self::Bytes => $this->toBytes($text),
                self::FullDate => new FullDate($text),
                self::DateTime => str_contains($text, '.') ?
                null :
                DateTimeValue::fromDateTime((new DateTimeValue($text))->getDateTime()),
            };
        } catch (CborException) {
            return null;
        }
    }


    protected function toInteger(string $text): ?IntegerValue
    {
        if (preg_match('/^([+-]?)0*([0-9]+)\z/', $text, $parts) !== 1) {
            return null;
        }

        // Without the leading zeros, which it would refuse. It refuses what is out of range too.
        $integer = filter_var($parts[1] . $parts[2], FILTER_VALIDATE_INT);

        return is_int($integer) ? new IntegerValue($integer) : null;
    }


    protected function toBytes(string $text): ?ByteString
    {
        $bytes = base64_decode(strtr($text, '-_', '+/'), true);

        // The one spelling of the octets: no padding, no other alphabet, and no bits after the last octet.
        return is_string($bytes) && rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=') === $text ?
        new ByteString($bytes) :
        null;
    }
}
