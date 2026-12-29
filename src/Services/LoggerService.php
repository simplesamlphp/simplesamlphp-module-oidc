<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidc\Services;

use JsonException;
use Psr\Log\InvalidArgumentException;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use ReflectionReference;
use SimpleSAML\Logger;
use Stringable;

class LoggerService implements LoggerInterface
{
    /**
     * What a line of the log may not hold: control characters, among them the C0 line breaks and U+0085, format
     * characters, among them the bidirectional overrides which make text read in another order, and the line and
     * paragraph separators. In a message, a run of them gives way to one space.
     */
    protected const string NOT_IN_A_LOG_LINE = '/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/u';

    /**
     * The same for a message which is not valid UTF-8, which the pattern above can not read: only printable ASCII
     * stays.
     */
    protected const string NOT_IN_A_LOG_LINE_WHICH_IS_NOT_UTF8 = '/[^\x20-\x7E]+/';

    /**
     * What is a JSON escape in a context: the same characters, and the percent sign of what SimpleSAMLphp's logger
     * takes for a part of its format, as it replaces those in the text it writes too. Another percent sign, such as
     * in a URL, stays.
     */
    protected const string ESCAPED_IN_A_CONTEXT =
    '/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+|%(?=date|level|msg|process|srcip|stat|trackid)/u';

    /**
     * Text stays readable. The exception, and not json_last_error(), tells of a failure, so the caller's own state
     * there stays as it is.
     */
    protected const int CONTEXT_ENCODING = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE |
    JSON_PRESERVE_ZERO_FRACTION | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR;

    /**
     * How many arrays of a context, one in another, are written. JSON readers have a limit too, and would refuse the
     * whole context: for json_decode() it is 512.
     */
    protected const int MAX_CONTEXT_LEVELS = 100;


    public function emergency(string|Stringable $message, array $context = []): void
    {
        Logger::emergency($this->asOneLine($message, $context));
    }


    public function alert(string|Stringable $message, array $context = []): void
    {
        Logger::alert($this->asOneLine($message, $context));
    }


    public function critical(string|Stringable $message, array $context = []): void
    {
        Logger::critical($this->asOneLine($message, $context));
    }


    public function error(string|Stringable $message, array $context = []): void
    {
        Logger::error($this->asOneLine($message, $context));
    }


    public function warning(string|Stringable $message, array $context = []): void
    {
        Logger::warning($this->asOneLine($message, $context));
    }


    public function notice(string|Stringable $message, array $context = []): void
    {
        Logger::notice($this->asOneLine($message, $context));
    }


    public function info(string|Stringable $message, array $context = []): void
    {
        Logger::info($this->asOneLine($message, $context));
    }


    public function debug(string|Stringable $message, array $context = []): void
    {
        Logger::debug($this->asOneLine($message, $context));
    }


    public function log(mixed $level, string|Stringable $message, array $context = []): void
    {
        match ($level) {
            LogLevel::ALERT => $this->alert($message, $context),
            LogLevel::CRITICAL => $this->critical($message, $context),
            LogLevel::DEBUG => $this->debug($message, $context),
            LogLevel::EMERGENCY => $this->emergency($message, $context),
            LogLevel::ERROR => $this->error($message, $context),
            LogLevel::INFO => $this->info($message, $context),
            LogLevel::NOTICE => $this->notice($message, $context),
            LogLevel::WARNING => $this->warning($message, $context),
            default => throw new InvalidArgumentException("Unrecognized log level '$level'"),
        };
    }


    public static function getInstance(): self
    {
        return new self();
    }


    /**
     * A message and its context as the one line they are written on. Both often hold what a request sent, whether or
     * not the request goes on to be accepted, and SimpleSAMLphp's logger writes what it is given, so a line break in
     * such a value would let the sender add lines of their own to the log.
     */
    protected function asOneLine(string|Stringable $message, array $context): string
    {
        $message = (string)$message;

        $line = preg_replace(self::NOT_IN_A_LOG_LINE, ' ', $message) ??
        (string)preg_replace(self::NOT_IN_A_LOG_LINE_WHICH_IS_NOT_UTF8, ' ', $message);

        return $context === [] ? $line : $line . ' ' . $this->contextAsJson($context);
    }


    /**
     * The context as one line of JSON. What JSON leaves as it is, but the line may not hold or SimpleSAMLphp's logger
     * would replace, gets an escape too. So text can be read back as it was sent, and two keys which differ in such a
     * character only stay two.
     */
    protected function contextAsJson(array $context): string
    {
        try {
            $json = json_encode($this->asWritableValue($context), self::CONTEXT_ENCODING);
        } catch (JsonException $exception) {
            // The entry is worth more than its context.
            return '(context not written: ' . $exception->getMessage() . ')';
        }

        return (string)preg_replace_callback(
            self::ESCAPED_IN_A_CONTEXT,
            // json_encode() leaves U+007F and the percent sign as they are, as any other ASCII.
            static fn(array $match): string => str_replace(
                ["\x7F", '%'],
                ['\u007f', '\u0025'],
                trim(json_encode($match[0], JSON_THROW_ON_ERROR), '"'),
            ),
            $json,
        );
    }


    /**
     * A copy of a value of the context in which JSON can write everything. It is built from the values, as a context
     * can hold references, through which a change made in place would reach the caller's own variables.
     *
     * An object is written as var_export() writes it, as text: with its private properties and without running any of
     * its code, where JSON would show its public properties only, or whatever its jsonSerialize() answers or throws.
     * So is a number which is not finite, which JSON does not have, and any other value is there as its type.
     *
     * @param list<string> $within The references which the array is reached through, by which it is known if it holds
     *   itself.
     */
    protected function asWritableValue(mixed $value, int $level = 1, array $within = []): mixed
    {
        if (is_array($value)) {
            if ($level > self::MAX_CONTEXT_LEVELS) {
                return '(nested too deeply)';
            }

            $writable = [];
            /** @var mixed $item */
            foreach ($value as $key => $item) {
                $reference = is_array($item) ? ReflectionReference::fromArrayElement($value, $key)?->getId() : null;
                /** @psalm-suppress MixedAssignment */
                $writable[$key] = in_array($reference, $within, true) ?
                '(refers to itself)' :
                $this->asWritableValue($item, $level + 1, $reference === null ? $within : [...$within, $reference]);
            }

            return $writable;
        }

        if (is_object($value) || (is_float($value) && !is_finite($value))) {
            return var_export($value, true);
        }

        return is_null($value) || is_scalar($value) ? $value : get_debug_type($value);
    }
}
