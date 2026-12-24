# Windows minifilter Aegis

## Состав

- `aegis_minifilter.c` регистрирует файловый minifilter и отслеживает `IRP_MJ_CREATE`, `IRP_MJ_SET_INFORMATION` и создание исполняемых секций.
- `aegis_filter_protocol.h` задаёт версионируемую структуру событий для порта Filter Manager.
- `monitoring/windows/process/aegis_filter_service.cpp` принимает события через Filter Manager и пишет журнал в `%ProgramData%\Aegis\filter-events.log`.
- `AegisFilter.inf` описывает установку minifilter.

## Сборка

Из корня репозитория:

```powershell
.\tools\windows\build_minifilter.ps1 -Configuration Debug
.\tools\windows\build_minifilter.ps1 -Configuration Release
```

Либо через CMake: `cmake --build <каталог-сборки> --target aegis_windows_minifilter`.

Скрипт собирает `.sys` и службу MSVC, затем проверяет INF и создаёт каталог через Inf2Cat. На проверенной машине использованы MSVC из Visual Studio 2022, Windows SDK 10.0.26100.0 и WDK 10.0.28000.0.

## Границы текущей реализации

Это первый рабочий контур наблюдения за файловыми событиями. Он передаёт события службе; он пока не анализирует файл в момент открытия и не запрещает его запуск или изменение. Для предотвращения нужны интеграция службы со сканером, безопасный двусторонний протокол принятия решения, политика отказа при недоступности службы и испытания в изолированной VM.

В INF пока указан тестовый altitude `385201`. Для распространения драйвера требуется зарегистрированный уникальный altitude. Созданный `.cat` не подписан. Драйвер не загружали в текущую Windows-сессию и не включали тестовую подпись системы.

