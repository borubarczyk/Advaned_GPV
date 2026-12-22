# GPO Explorer

Przeglądarka zasad grupy **tylko do odczytu**. Podajesz GUID, a program pokazuje wszystko o tym GPO: ustawienia, linki, uprawnienia, wersje, pliki i problemy. Wygląd jest wspólny z Domain Ops i Helpdesk Tools; PIN-u, MFA ani blokady nie ma.

Całość to jeden plik: `GPO-Explorer.ps1`.

## Wymagania

- Windows z Windows PowerShell 5.1 albo PowerShell 7.
- Konto z prawem odczytu GPO w domenie. RSAT i GPMC nie są potrzebne.

## Uruchomienie

```powershell
# okno
powershell.exe -ExecutionPolicy Bypass -File .\GPO-Explorer.ps1

# okno od razu na wybranym GPO
.\GPO-Explorer.ps1 31B2F340-016D-11D2-945F-00C04FB984F9 -Gui

# raport w konsoli, do HTML albo JSON
.\GPO-Explorer.ps1 31B2F340-016D-11D2-945F-00C04FB984F9
.\GPO-Explorer.ps1 31B2F340-016D-11D2-945F-00C04FB984F9 -HtmlReport C:\Temp\gpo.html -JsonReport C:\Temp\gpo.json

# lista GPO i szukanie w ustawieniach całej domeny
.\GPO-Explorer.ps1 -List
.\GPO-Explorer.ps1 -Find WUServer

# szukanie po nazwie wśród wszystkich zasad ADMX, także nieskonfigurowanych
.\GPO-Explorer.ps1 -FindPolicy "Automatic Updates"

# bez domeny: kopia zapasowa GPMC albo skopiowany folder Policies
.\GPO-Explorer.ps1 -Gui -Path D:\KopieGPO
```

Inne konto: `runas /netonly /user:DOMENA\konto powershell.exe`, a potem uruchomienie z `-Domain` lub `-Server`.

## Szukanie po GUID

GUID może być w klamrach i bez, bez myślników, we fragmencie, w ścieżce SYSVOL albo w skopiowanym wpisie dziennika. Działa też nazwa. Jeśli GUID nie należy do GPO, program sprawdza, czy to rozszerzenie klienta (CSE), filtr WMI, osierocony folder w SYSVOL albo inny obiekt AD.

## Co pokazuje

| Widok | Zawartość |
| --- | --- |
| Podsumowanie | stan, właściciel, daty, wersje w AD i SYSVOL, filtrowanie zabezpieczeń, filtr WMI z zapytaniem, rozszerzenia |
| Ustawienia | drzewo jak w edytorze zasad; nazwy i opisy z szablonów ADMX, a przy każdym ustawieniu zapis źródłowy (np. klucz rejestru) |
| Problemy | m.in. hasła `cpassword`, niezgodne wersje, brak folderu SYSVOL, brak linków, MS16-072, edycja dla szerokich grup |
| Linki, Uprawnienia, Pliki SYSVOL | OU, domena i lokacje; prawa na tożsamość; każdy plik z informacją, czy został odczytany |
| Porównaj z innym | różnice ustawień dwóch GPO |
| Cała domena | wszystkie GPO, szukanie tekstu we wszystkich ustawieniach, kontrola wszystkich GPO |
| Zasady ADMX | każda zasada z szablonów, także nieskonfigurowana, z listą GPO, które ją ustawiają |

Odczytywane są: szablony administracyjne, zabezpieczenia, inspekcja, preferencje z filtrowaniem elementów, skrypty, przekierowanie folderów, reguły zapory, AppLocker, instalacja oprogramowania i drukarki wdrożone. Pliki w innych formatach są na liście z oznaczeniem „Bez analizy”.

Skróty: `Ctrl+K` szukaj, `Ctrl+G` pole GUID, `Ctrl+F` filtr, `Ctrl+L` dziennik, `Ctrl+1/2` przestrzenie, `F5` odśwież.

## Ograniczenia

- Linki są sprawdzane w jednej domenie i w lokacjach. Linków z innych domen lasu program nie widzi.
- Program pokazuje zawartość GPO, a nie wynik na konkretnym komputerze (do tego służy `gpresult`).
- Nazwy ustawień są w języku systemu, jeśli są dla niego pliki ADML; inaczej po angielsku.

- Pełne nazwy opcji zabezpieczeń pochodzą z systemu, na którym działa program. Gdy system ich nie podaje, nazwa jest po angielsku. Szukanie po angielskiej nazwie działa zawsze dla opcji z wbudowanej listy.
- „Nie wiadomo” w katalogu zasad oznacza, że części GPO nie udało się odczytać.

## Co zapisuje

Tylko `%APPDATA%\GpoExplorer\settings.json` (motyw, połączenie, ulubione, rozmiar okna) i pliki, które sam wyeksportujesz. Haseł z preferencji nie pokazuje ani nie eksportuje.

Plik skryptu musi pozostać w kodowaniu UTF-8 z BOM, inaczej Windows PowerShell 5.1 popsuje polskie znaki.
