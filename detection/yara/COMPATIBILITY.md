# Совместимость правил YARA

Поставляемые правила собраны из `yara.yar` проекта MicroHealthLLC/threat-signatures и скомпилированы YARA 4.6.0 для Windows x64.

Из исходного файла пропущено 13 правил из 7 558: семь правил `*_hunter` используют поле `vt.metadata.new_file`; ещё несколько используют модули `vt` или `magic`; одно правило содержит синтаксическую ошибку в исходном feed.

Список исключений записан комментариями в `aegis_supported.yar`. Собранный набор содержит 7 545 правил. При обновлении исходного файла сначала снова прогони компилятор: если он сообщит об ошибках, исключи только несовместимые правила и запиши причины здесь. Не удаляй импорты или правила вслепую.

Сборка правилами из проекта:

```powershell
tools\yara\win64\yarac64.exe -w detection\yara\aegis_supported.yar detection\yara\compiled_rules.yarc
```

Источник правил: [MicroHealthLLC/threat-signatures](https://github.com/MicroHealthLLC/threat-signatures). Лицензия движка YARA находится в `tools/yara/UPSTREAM-LICENSE.txt`; уведомление и лицензия набора правил лежат в `detection/signatures/`.
