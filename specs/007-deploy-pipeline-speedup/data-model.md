# Data model

## Artifact cache entry
Версия/платформа/имя, bytes, независимый ожидаемый SHA-256 и происхождение pin; приватное расположение. Состояния absent → verified temporary → atomically published → verified on each read; mismatch/unsafe ownership → rejected, не использовать. Lock wheels охватывает транзитивные зависимости и совместимые платформы.

## Candidate and validation
Candidate связан с commit, инструментами, исходными миграциями и manifest/hashes всех файлов. Pre-build local report не подтверждает ещё не созданный bundle; post-build report проверяет именно candidate перед первой SSH-операцией. Remote gates проверяют живые узлы и не заменяются локальным отчётом. Ошибка имеет стабильный код; traceback — отдельный приватный файл на запуск, не stdout, без раскрытия секретов публичному выводу.

## Replacement identity snapshot
До fencing: scope текущих/прошлых целей, primary identity, cloud operation → exit, точные SSH pins, архитектура и binding к candidate. Неизвестная identity или неоднозначное сопоставление → stop без fencing. Снимок immutable в приватном состоянии и проверяется повторно под lifecycle lease/drain.

## Controller attestation
После bootstrap: candidate controller, immutable installer path и digest согласно manifest, layout и архитектура, привязка к сохранённому snapshot. Только успешная проверка разрешает acquire/stage/publish; ошибка → публикация выключена, сохранение fence/lease и cleanup по существующим правилам. Ни один pre-fence snapshot не утверждает, что controller уже работает.

## Phase measurement
Запись: run ID, phase, при необходимости безопасный идентификатор узла, монотонная длительность и исход; без секретов и raw transport output. Измерения cold/warm имеют одинаковые входы и отдельно показывают cache state, окружение и пропуски.
