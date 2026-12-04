# Учебный цикл автоматизации

Полностью вымышленный пример: версия `v1` намеренно завершается ошибкой на количестве 0, `v2` принимает его и создаёт локальный отчёт. Реальные системы, данные и языковая модель не используются. Обе версии заранее подготовлены для учебного примера; это не подтверждает, что агент автоматически исправил код. Для отдельного теста агента в v1 приложены вымышленные правила в `diagnostic-context.txt`; их хэш указан в манифесте.

## 1. Создать временную копию

Выполняйте команды из корня репозитория в macOS/Linux. `DEMO_DIR` — новая временная папка, не записывайте результаты внутрь репозитория.

```bash
DEMO_DIR="$(mktemp -d)"
cp -R examples/automation-demo/. "$DEMO_DIR/"
printf 'Учебная папка: %s\n' "$DEMO_DIR"
```

## 2. Запустить старую версию и изучить инцидент

```bash
python3 skills/process-automation-engineer/scripts/automation_runtime.py activate --workspace "$DEMO_DIR" --version v1
python3 skills/process-automation-engineer/scripts/automation_runtime.py run --workspace "$DEMO_DIR" --idempotency-key TEST-001 --input "$DEMO_DIR/input.json" --include-stderr
```

Второй вызов **специально завершится с кодом 1**: `v1` не обрабатывает количество 0. Посмотрите результат и файлы журнала и инцидента:

```bash
python3 skills/process-automation-engineer/scripts/automation_runtime.py status --workspace "$DEMO_DIR"
cat "$DEMO_DIR/events.jsonl"
cat "$DEMO_DIR"/incidents/*.json
```

`--include-stderr` использован только с заведомо вымышленным текстом ошибки. Для реальных данных он может раскрыть секреты: маскирование не гарантирует удаление всей конфиденциальной информации. Без этого флага будет сохранена минимальная диагностика. Здесь `v1` не создаёт отчёт и не выполняет внешних действий. Перед разрешением повтора в реальном процессе проверьте фактические побочные эффекты и внешние системы.

## Дополнительно: запустить Codex на инциденте

Если установлен и авторизован Codex CLI, можно отдельно проверить реальное пробуждение агента до разрешения повтора. Команда делает вызов модели и может расходовать токены; результат останется в `proposals/`, активная версия автоматически не изменяется. Выполняйте только для вымышленного примера:

```bash
python3 skills/process-automation-engineer/scripts/incident_dispatcher.py dispatch --workspace "$DEMO_DIR" --adapter "$(pwd)/skills/process-automation-engineer/scripts/codex_incident_adapter.py" --enable-agent --timeout 300 --max-incidents 1 --max-attempts 1
```

Изучите `dispatch/`, `dispatch-events.jsonl` и `proposals/` в учебной папке. Агент получает только подготовленный синтетический контекст, проверенный исходник и минимизированные события, а не произвольное содержимое stderr или исходную заявку. Успешный запуск адаптера не гарантирует, что агент определил причину или предложил работающую версию. Реальный процесс требует отдельно настроенного планировщика, прав, защиты данных и проверки кандидата.

## 3. Разрешить повтор и запустить исправленную версию

После проверки отсутствия побочных эффектов в этом примере:

```bash
python3 skills/process-automation-engineer/scripts/automation_runtime.py resolve --workspace "$DEMO_DIR" --idempotency-key TEST-001 --resolution confirmed-no-effects
python3 skills/process-automation-engineer/scripts/automation_runtime.py activate --workspace "$DEMO_DIR" --version v2
python3 skills/process-automation-engineer/scripts/automation_runtime.py run --workspace "$DEMO_DIR" --idempotency-key TEST-001 --input "$DEMO_DIR/input.json" --allow-local-write
cat "$DEMO_DIR/reports/TEST-001.json"
```

Ожидается отчёт с `request_id: TEST-001`, `quantity: 0` и `status: processed`. Повтор успешно завершённого ключа не исполняет задачу снова.

## 4. Откат и ограничения

```bash
python3 skills/process-automation-engineer/scripts/automation_runtime.py activate --workspace "$DEMO_DIR" --version v1
python3 skills/process-automation-engineer/scripts/automation_runtime.py status --workspace "$DEMO_DIR"
```

Откат переключает код на `v1`, но не удаляет отчёт и не отменяет внешние эффекты. Старый успешный ключ не будет выполнен повторно. Для нового прохождения создайте новую временную папку. Этот пример запускается вручную. Планировщик и вебхук не устанавливаются автоматически; отдельная команда выше может вызвать реальный агент при доступном Codex CLI.

[Посмотреть пример версии, фактически предложенной Codex на таком синтетическом сбое](observed-agent-proposal/README.md). Эта версия была отдельно проверена и включена только во временном тестовом каталоге.
