<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\oidc\unit\Services;

use JsonSerializable;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\InvalidArgumentException;
use Psr\Log\LogLevel;
use ReflectionProperty;
use RuntimeException;
use SimpleSAML\Logger;
use SimpleSAML\Logger\LoggingHandlerInterface;
use SimpleSAML\Module\oidc\Server\RequestRules\Result;
use SimpleSAML\Module\oidc\Services\LoggerService;
use SimpleSAML\OpenID\Codebooks\ClientAuthenticationMethodsEnum;
use Stringable;

/**
 * The PSR-3 logger the module's services log through, over SimpleSAMLphp's static `Logger`.
 *
 * Each of the eight level methods calls the `Logger` method of the same level with the message and, when
 * there is a context, a space and the context as JSON, all of it kept to one line; `log()` dispatches on the
 * PSR-3 level names and refuses any other. The tests stand a logging handler in for SimpleSAMLphp's own
 * -- the seam `Logger::setLoggingHandler()` offers -- and open the level up to debug, so every line
 * reaches the handler with its SimpleSAMLphp level and the line as the logger formats it, which ends with
 * what was logged. What `Logger` had before is put back afterwards.
 */
#[CoversClass(LoggerService::class)]
#[AllowMockObjectsWithoutExpectations]
class LoggerServiceTest extends TestCase
{
    protected const string MESSAGE = 'Something happened.';

    protected const array CONTEXT = ['clientId' => 'client-a1b2c3', 'attempt' => 2];

    protected const string CONTEXT_AS_WRITTEN = '{"clientId":"client-a1b2c3","attempt":2}';

    /**
     * The state of SimpleSAMLphp's `Logger` which the tests change.
     */
    protected const array LOGGER_STATE = ['loggingHandler', 'logLevel', 'trackid'];


    protected MockObject $loggingHandlerMock;

    /** @var array<string,mixed> */
    protected array $loggerStateBefore = [];


    protected function setUp(): void
    {
        foreach (self::LOGGER_STATE as $property) {
            $this->loggerStateBefore[$property] = (new ReflectionProperty(Logger::class, $property))->getValue();
        }

        $this->loggingHandlerMock = $this->createMock(LoggingHandlerInterface::class);
        Logger::setLoggingHandler($this->loggingHandlerMock);
        Logger::setLogLevel(Logger::DEBUG);
    }


    protected function tearDown(): void
    {
        foreach ($this->loggerStateBefore as $property => $value) {
            (new ReflectionProperty(Logger::class, $property))->setValue(null, $value);
        }
    }


    protected function sut(): LoggerService
    {
        return new LoggerService();
    }


    protected function expectOneLine(int $level, string $message): void
    {
        $this->loggingHandlerMock->expects($this->once())
            ->method('log')
            ->with($level, $this->stringEndsWith('] ' . $message));
    }


    public function testCanCreateInstance(): void
    {
        $this->assertInstanceOf(LoggerService::class, $this->sut());
    }


    /**
     * Not a singleton, whatever the name: each call is a new instance.
     */
    public function testGetInstanceIsANewInstanceEachTime(): void
    {
        $this->assertInstanceOf(LoggerService::class, LoggerService::getInstance());
        $this->assertNotSame(LoggerService::getInstance(), LoggerService::getInstance());
    }


    #[DataProvider('levelProvider')]
    public function testLogsAtTheLevelOfTheMethod(string $method, int $level): void
    {
        $this->expectOneLine($level, self::MESSAGE);

        $this->sut()->{$method}(self::MESSAGE);
    }


    #[DataProvider('levelProvider')]
    public function testLogsAtTheLevelNamedToLog(string $method, int $level): void
    {
        $this->expectOneLine($level, self::MESSAGE);

        $this->sut()->log($method, self::MESSAGE);
    }


    /**
     * The PSR-3 method names are the PSR-3 level names, so one list serves both.
     *
     * @return array<string,array{string,int}>
     */
    public static function levelProvider(): array
    {
        return [
            'emergency' => [LogLevel::EMERGENCY, Logger::EMERG],
            'alert' => [LogLevel::ALERT, Logger::ALERT],
            'critical' => [LogLevel::CRITICAL, Logger::CRIT],
            'error' => [LogLevel::ERROR, Logger::ERR],
            'warning' => [LogLevel::WARNING, Logger::WARNING],
            'notice' => [LogLevel::NOTICE, Logger::NOTICE],
            'info' => [LogLevel::INFO, Logger::INFO],
            'debug' => [LogLevel::DEBUG, Logger::DEBUG],
        ];
    }


    public function testAppendsTheContextAsJson(): void
    {
        $this->expectOneLine(Logger::WARNING, self::MESSAGE . ' ' . self::CONTEXT_AS_WRITTEN);

        $this->sut()->warning(self::MESSAGE, self::CONTEXT);
    }


    #[DataProvider('levelProvider')]
    public function testAppendsTheContextThroughLogAtEveryLevel(string $method, int $level): void
    {
        $this->expectOneLine($level, self::MESSAGE . ' ' . self::CONTEXT_AS_WRITTEN);

        $this->sut()->log($method, self::MESSAGE, self::CONTEXT);
    }


    public function testAppendsNothingForAnEmptyContext(): void
    {
        $this->expectOneLine(Logger::ERR, self::MESSAGE);

        $this->sut()->error(self::MESSAGE, []);
    }


    public function testWritesAStringableMessageAsItsString(): void
    {
        $message = new class implements Stringable {
            public function __toString(): string
            {
                return 'Something stringable happened.';
            }
        };
        $this->expectOneLine(Logger::NOTICE, 'Something stringable happened.');

        $this->sut()->notice($message);
    }


    /**
     * Refused with PSR-3's own exception naming the level, and nothing is logged.
     */
    public function testRefusesALevelWhichIsNotAPsr3One(): void
    {
        $this->loggingHandlerMock->expects($this->never())->method('log');

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageMatches("/\AUnrecognized log level 'verbose'\z/");

        $this->sut()->log('verbose', self::MESSAGE);
    }


    #[DataProvider('disallowedCharacterProvider')]
    public function testKeepsAMessageToOneLine(string $character): void
    {
        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning('before' . $character . 'after'),
        );

        $this->assertOneLine($line, $character);
        $this->assertStringEndsWith('] before after', $line);
    }


    /**
     * In a value, a key and a value further in, as a query string sent to the OP can have all three. The character
     * stays there as its escape.
     */
    #[DataProvider('disallowedCharacterProvider')]
    public function testKeepsAContextToOneLine(string $character): void
    {
        $sent = 'before' . $character . 'after';

        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning(self::MESSAGE, [
                'value' => $sent,
                $sent => 'key',
                'nested' => ['list' => [$sent]],
            ]),
        );

        $this->assertOneLine($line, $character);
        $this->assertSame(
            3,
            preg_match_all('/before(?:\\\\[a-z]|\\\\u[0-9a-f]{4})+after/', $line),
            'Each of the three places should still hold the text around the character: ' . $line,
        );
    }


    /**
     * @return array<string,array{string}>
     */
    public static function disallowedCharacterProvider(): array
    {
        return [
            'line feed' => ["\n"],
            'carriage return' => ["\r"],
            'carriage return and line feed' => ["\r\n"],
            'vertical tab' => ["\x0B"],
            'form feed' => ["\x0C"],
            'tab' => ["\t"],
            'NUL' => ["\0"],
            'escape, as ANSI sequences start with' => ["\x1B"],
            'delete' => ["\x7F"],
            'next line, U+0085' => ["\u{0085}"],
            'line separator, U+2028' => ["\u{2028}"],
            'paragraph separator, U+2029' => ["\u{2029}"],
            'right-to-left override, U+202E' => ["\u{202E}"],
            'right-to-left isolate, U+2067' => ["\u{2067}"],
            'tag, U+E0001, past the first plane' => ["\u{E0001}"],
        ];
    }


    #[DataProvider('levelProvider')]
    public function testKeepsALineToOneAtEveryLevel(string $method, int $level): void
    {
        $this->expectOneLine($level, 'before after {"value":"before\u0085after"}');

        $this->sut()->{$method}("before\nafter", ['value' => "before\u{0085}after"]);
    }


    public function testARunOfDisallowedCharactersGivesWayToOneSpace(): void
    {
        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning("before\r\n\r\n\u{2028}\t\x1Bafter"),
        );

        $this->assertStringEndsWith('] before after', $line);
    }


    /**
     * Whoever reads the log can tell what was sent.
     */
    #[DataProvider('disallowedCharacterProvider')]
    public function testAContextHoldingADisallowedCharacterCanStillBeReadBack(string $character): void
    {
        $sent = 'before' . $character . 'NOTICE [forged00] after';

        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning(self::MESSAGE, ['value' => $sent, $sent => 'key']),
        );

        $this->assertOneLine($line, $character);
        $this->assertSame(['value' => $sent, $sent => 'key'], $this->contextIn($line));
    }


    /**
     * Keys which differ in a disallowed character only stay two: a reader of the JSON would keep the last one of two
     * equal keys, so a sender could hide a value behind another one.
     */
    public function testKeysWhichDifferInADisallowedCharacterOnlyStayTwo(): void
    {
        $context = ['a b' => 'shown', "a\u{200B}b" => 'hidden', "a\u{202E}b" => 'too'];

        $line = $this->lineWrittenBy(fn(LoggerService $logger) => $logger->warning(self::MESSAGE, $context));

        $this->assertStringEndsWith('{"a b":"shown","a\u200bb":"hidden","a\u202eb":"too"}', $line);
        $this->assertSame($context, $this->contextIn($line));
    }


    /**
     * SimpleSAMLphp's logger replaces the parts of its format in the text too: `%stat` with nothing, for one, which
     * would make these two keys equal. The handlers do the same with the process name, the level and the date.
     */
    public function testAContextHoldingAPartOfTheLogFormatCanStillBeReadBack(): void
    {
        $context = [
            'item%stat' => 'one',
            'item' => 'two',
            'all' => '%date{M j H:i:s} %process %level %stat[%trackid] %srcip %msg',
        ];

        $line = $this->lineWrittenBy(fn(LoggerService $logger) => $logger->warning(self::MESSAGE, $context));

        $written = substr($line, (int)strpos($line, '{"'));
        $this->assertStringNotContainsString('%', $written);
        $this->assertSame($context, $this->contextIn($line));
    }


    /**
     * What is not a disallowed character stays as it was: other alphabets in the message and in the context, and
     * a URI in the context without its slashes escaped.
     */
    public function testLeavesOtherTextAsItIs(): void
    {
        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->notice('Ivančić, 日本語, 100% "quoted".', [
                'name' => 'Ivančić',
                'redirect_uri' => 'https://rp.example/cb?a=%C4%8D%da',
            ]),
        );

        $this->assertStringEndsWith(
            '] Ivančić, 日本語, 100% "quoted". {"name":"Ivančić","redirect_uri":"https://rp.example/cb?a=%C4%8D%da"}',
            $line,
        );
    }


    /**
     * A request can send any bytes. The pattern which reads UTF-8 can not read these, and they must not get a
     * disallowed character past it, a multi-byte one included, or cost the line altogether. The context stays as it is.
     */
    #[DataProvider('disallowedCharacterProvider')]
    public function testKeepsAMessageWhichIsNotUtf8ToOneLine(string $character): void
    {
        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning("before\xFE" . $character . 'after', ['name' => 'Ivančić']),
        );

        $this->assertOneLine($line, $character);
        $this->assertOneLine($line, "\xFE");
        $this->assertStringEndsWith('] before after {"name":"Ivančić"}', $line);
    }


    public function testKeepsAContextWhichIsNotUtf8ToOneLine(): void
    {
        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning(
                self::MESSAGE,
                ['value' => "before\xFF\nafter", "key\xFF" => 1],
            ),
        );

        $this->assertOneLine($line, "\n");
        $this->assertOneLine($line, "\xFF");
        $this->assertStringEndsWith(self::MESSAGE . " {\"value\":\"before\u{FFFD}\\nafter\",\"key\u{FFFD}\":1}", $line);
    }


    /**
     * As AuthCodeGrant logs the results of its rules: JSON would write such an object as `{}`, losing its value, so it
     * is there as var_export() writes it, in a value of the JSON and further in, and a line break it holds stays
     * escaped.
     */
    public function testWritesAnObjectInAContextAsVarExportWritesIt(): void
    {
        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->debug(self::MESSAGE, [
                'object' => new Result('some-rule', 'protected value'),
                'nested' => ['list' => [new Result('other-rule', "line\nbreak")]],
                'enum' => ClientAuthenticationMethodsEnum::None,
            ]),
        );

        $this->assertOneLine($line, "\n");
        $this->assertSame(2, substr_count($line, 'RequestRules\\\\Result::__set_state'));
        $this->assertStringContainsString("'value' => 'protected value'", $line);
        $this->assertStringContainsString("'value' => 'line\\nbreak'", $line);
        $this->assertStringContainsString('ClientAuthenticationMethodsEnum::None', $line);
    }


    /**
     * No code of an object in the context runs for the log line, so none of it can cost the caller its request.
     */
    public function testDoesNotRunJsonSerializationOfAnObjectInAContext(): void
    {
        $object = new class implements JsonSerializable {
            public function jsonSerialize(): never
            {
                throw new RuntimeException('Not for a log line.');
            }
        };

        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning(self::MESSAGE, ['fine' => 'kept', 'object' => $object]),
        );

        $this->assertOneLine($line, "\n");
        $this->assertStringContainsString(self::MESSAGE . ' {"fine":"kept","object":"', $line);
    }


    /**
     * What JSON has no form for is there as text, and does not cost the entry, or pass for another value.
     */
    #[DataProvider('valueJsonHasNoFormForProvider')]
    public function testWritesAValueJsonHasNoFormForAsText(mixed $value, string $expected): void
    {
        $this->expectOneLine(Logger::WARNING, self::MESSAGE . ' {"fine":"kept","other":"' . $expected . '"}');

        $this->sut()->warning(self::MESSAGE, ['fine' => 'kept', 'other' => $value]);
    }


    /**
     * @return array<string,array{mixed,string}>
     */
    public static function valueJsonHasNoFormForProvider(): array
    {
        return [
            'infinity' => [INF, 'INF'],
            'negative infinity' => [-INF, '-INF'],
            'not a number' => [NAN, 'NAN'],
            'a resource' => [fopen('php://memory', 'r'), 'resource (stream)'],
        ];
    }


    public function testWritesPlainValuesAsJsonHasThem(): void
    {
        $this->expectOneLine(
            Logger::WARNING,
            self::MESSAGE . ' {"null":null,"true":true,"int":1,"float":1.5,"whole":1.0,"list":[]}',
        );

        $this->sut()->warning(
            self::MESSAGE,
            ['null' => null, 'true' => true, 'int' => 1, 'float' => 1.5, 'whole' => 1.0, 'list' => []],
        );
    }


    /**
     * Arrays one in another are written up to the hundredth, the context itself being the first, so that a reader with
     * a limit of its own can still read the rest of the context.
     */
    public function testWritesAContextUpToAHundredLevels(): void
    {
        $line = $this->lineWrittenBy(
            fn(LoggerService $logger) => $logger->warning(
                self::MESSAGE,
                ['fits' => $this->nested(99), 'other' => $this->nested(100), 'deep' => $this->nested(600)],
            ),
        );

        $context = $this->contextIn($line);
        $this->assertSame(['fits', 'other', 'deep'], array_keys($context));
        $this->assertSame($this->nested(99), $context['fits']);
        $this->assertSame($this->nested(99, '(nested too deeply)'), $context['other']);
        $this->assertSame($context['other'], $context['deep']);
    }


    /**
     * A context can hold references. What is behind them is the caller's, and stays as it was: a variable, and a
     * property whose type would not even take the text.
     */
    public function testLeavesWhatAContextRefersToAsItWas(): void
    {
        $result = new Result('some-rule', 'value');
        $variable = $result;
        $owner = new class ($result) {
            public function __construct(public Result $property)
            {
            }
        };
        $list = [$result];

        $line = $this->lineWrittenBy(
            function (LoggerService $logger) use (&$variable, $owner, &$list): void {
                $logger->warning(
                    self::MESSAGE,
                    ['variable' => &$variable, 'property' => &$owner->property, 'list' => &$list],
                );
            },
        );

        $this->assertSame(3, substr_count($line, 'Result::__set_state'));
        $this->assertSame($result, $variable);
        $this->assertSame($result, $owner->property);
        $this->assertSame([$result], $list);
    }


    /**
     * However often it does. An array which is only there twice is written twice.
     */
    public function testStillWritesAnArrayWhichHoldsItself(): void
    {
        $context = ['fine' => 'kept'];
        $context['itself'] = &$context;
        $context['again'] = &$context;
        $shared = ['value'];

        $line = $this->lineWrittenBy(
            function (LoggerService $logger) use (&$context, &$shared): void {
                $logger->warning(self::MESSAGE, ['holds' => &$context, 'one' => &$shared, 'two' => &$shared]);
            },
        );

        $this->assertSame(
            [
                'holds' => ['fine' => 'kept', 'itself' => '(refers to itself)', 'again' => '(refers to itself)'],
                'one' => ['value'],
                'two' => ['value'],
            ],
            $this->contextIn($line),
        );
    }


    /**
     * The caller may log what it got before it asks why JSON could not be read.
     */
    public function testLeavesTheLastJsonErrorOfTheCaller(): void
    {
        json_decode('{');
        $this->assertSame(JSON_ERROR_SYNTAX, json_last_error());

        $this->sut()->warning(self::MESSAGE, ['value' => "before\u{202E}after"]);

        $this->assertSame(JSON_ERROR_SYNTAX, json_last_error());
        json_decode('{}');
    }


    /**
     * An array in as many arrays, itself included, as the levels say.
     */
    protected function nested(int $levels, mixed $bottom = []): array
    {
        $nested = $bottom;
        for ($level = is_array($bottom) ? 1 : 0; $level < $levels; $level++) {
            $nested = [$nested];
        }

        return (array)$nested;
    }


    /**
     * The context as a reader of the log gets it, with the limits json_decode() has by default.
     *
     * @return array<array-key,mixed>
     */
    protected function contextIn(string $line): array
    {
        $context = json_decode(substr($line, (int)strpos($line, '{"')), true, flags: JSON_THROW_ON_ERROR);
        $this->assertIsArray($context);

        return $context;
    }


    /**
     * The line as the logging handler got it, the one line the callback made the logger write.
     *
     * @param callable(\SimpleSAML\Module\oidc\Services\LoggerService): void $logging
     */
    protected function lineWrittenBy(callable $logging): string
    {
        $written = [];
        $this->loggingHandlerMock->method('log')->willReturnCallback(
            static function (int $level, string $line) use (&$written): void {
                $written[] = $line;
            },
        );

        $logging($this->sut());

        $this->assertCount(1, $written);

        return $written[0];
    }


    /**
     * Not by the class's own patterns: \R is what PCRE takes for a line break whichever way it is spelled, and the
     * character sent is looked for as it was sent. A line which is not valid UTF-8 fails too, as bytes which can not be
     * read could hide a line break from whoever reads them next, this assertion included.
     */
    protected function assertOneLine(string $line, string $character): void
    {
        $lines = preg_split('/\R/u', $line);
        $this->assertIsArray($lines, 'Not valid UTF-8: ' . bin2hex($line));
        $this->assertCount(1, $lines, 'More than one line: ' . bin2hex($line));
        $this->assertStringNotContainsString($character, $line);
        $this->assertDoesNotMatchRegularExpression('/[\x00-\x1F\x7F]/', $line);
    }
}
