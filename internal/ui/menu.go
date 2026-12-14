package ui

// menu.go — интерактивный выбор тестов.
//
// Ключевая особенность: ввод читается не обязательно из stdin. Основной способ
// запуска — `curl … | bash`, где stdin занят пайпом от curl; в этом случае
// Input() открывает /dev/tty, и меню продолжает работать. Если терминала нет
// вообще (cron, CI), main просто прогоняет все тесты без меню.
//
// Меню показывается заново после каждого прогона: программа завершается лишь
// по пункту 0 или по Ctrl+C.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// MenuItem — один пункт меню. Список строится из реестра тестов
// (cmd/serverok/tests.go), поэтому меню всегда соответствует набору тестов.
type MenuItem struct {
	ID    string // идентификатор теста, он же значение флага -test
	Title string // человекочитаемое имя, как в заголовке секции отчёта
	Note  string // зарезервировано под пояснение к пункту
}

// Input возвращает дескриптор для чтения ввода и признак интерактивности.
// Порядок: сначала stdin (обычный запуск из терминала), затем /dev/tty
// (запуск через пайп), иначе — интерактивности нет.
func Input() (*os.File, bool) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return os.Stdin, true
	}
	if tty, err := os.Open("/dev/tty"); err == nil {
		return tty, true
	}
	return nil, false
}

// Menu печатает нумерованный список тестов и возвращает выбранные ID.
// Второе значение — false, только если пользователь решил выйти (пункт 0) или
// ввод закончился: программа возвращается в меню после каждого прогона, и
// опечатка не должна её завершать — на неверный ввод меню спрашивает снова.
//
// Принимается io.Reader, а не *os.File, чтобы меню можно было прогонять в
// тестах через strings.Reader (см. menu_test.go).
func Menu(items []MenuItem, in io.Reader) ([]string, bool) {
	if in == nil {
		return nil, false
	}
	Blank()
	Header("Select tests to run")
	Line(Cyan(" Profiles: quick / standard / full"))

	for i, it := range items {
		if i == 0 {
			Line(Bold(" Hardware"))
		}
		if it.ID == "speedtest" {
			Line(Bold(" Network and services"))
		}
		Line(Green(fmt.Sprintf(" %2d) ", i+1)) + it.Title)
	}
	Line(Green("  a) ") + "Run all tests     " + Green("0) ") + "Quit")
	Divider()

	// Читатель создаётся один раз: bufio буферизует ввод, и новый читатель на
	// каждой попытке терял бы уже прочитанное из tty.
	reader := bufio.NewReader(in)
	for {
		// Диапазон печатается по факту, а не примером: пунктов уже десять, и
		// «1,3,5» не отвечало на вопрос, докуда вообще можно считать.
		write(Yellow(fmt.Sprintf(" Select (1-%d, a or profile): ", len(items))))
		line, err := reader.ReadString('\n')
		// Пустой ввод с ошибкой (закрытый tty, EOF) — выходим, не запуская ничего.
		if err != nil && line == "" {
			return nil, false
		}
		choice := strings.TrimSpace(strings.ToLower(line))
		switch choice {
		case "quick", "standard", "full":
			return []string{choice}, true
		case "0", "q", "quit", "exit":
			return nil, false
		case "", "a", "all":
			// Enter без ввода трактуется как «запустить всё» — самый частый сценарий.
			ids := make([]string, 0, len(items))
			for _, it := range items {
				ids = append(ids, it.ID)
			}
			return ids, true
		}

		// Разбор «1,3,5», «1 3 5» и «cpu,disk» — номера и ID можно смешивать.
		var ids []string
		for _, part := range strings.FieldsFunc(choice, func(r rune) bool { return r == ',' || r == ' ' }) {
			n := atoi(part)
			switch {
			case n >= 1 && n <= len(items):
				ids = append(ids, items[n-1].ID)
			default:
				// Не число (или число вне диапазона) — пробуем как идентификатор теста.
				for _, it := range items {
					if it.ID == part {
						ids = append(ids, it.ID)
					}
				}
			}
		}
		if len(ids) == 0 {
			Warn("nothing selected")
			continue
		}
		return ids, true
	}
}

// itoa — перевод номера пункта в строку без импорта strconv.
// Меню заведомо короче 100 пунктов, поэтому двух разрядов достаточно.
func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return string(rune('0'+n/10)) + string(rune('0'+n%10))
}

// atoi разбирает номер пункта и возвращает -1 для всего, что не является
// целым числом (тогда ввод трактуется как ID теста).
func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return -1
		}
		n = n*10 + int(r-'0')
	}
	if s == "" {
		return -1
	}
	return n
}

// Ask задаёт вопрос со свободным ответом и повторяет его, пока validate не
// примет введённое. Пустой ввод (просто Enter) означает отказ отвечать —
// возвращается пустая строка.
//
// Проверка передаётся колбэком, а не делается вызывающим в цикле, ровно по
// той же причине, что и в Menu: bufio.Reader создаётся один раз. Новый
// читатель на каждую попытку терял бы уже прочитанное из /dev/tty, и вторая
// попытка ввода не срабатывала бы.
func Ask(title, prompt string, validate func(string) (string, error), in io.Reader) string {
	if in == nil {
		return ""
	}
	Blank()
	Header(title)
	Divider()
	reader := bufio.NewReader(in)
	for {
		write(Yellow(" " + prompt + ": "))
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			return ""
		}
		answer := strings.TrimSpace(line)
		if answer == "" {
			return ""
		}
		value, err := validate(answer)
		if err != nil {
			Warn(err.Error())
			continue
		}
		return value
	}
}

// Choice — один вариант подменю: строка выбора и пояснение справа от неё.
type Choice struct {
	Label string
	Note  string
}

// Choose печатает пронумерованный список вариантов и возвращает индекс
// выбранного. Пустой ввод означает вариант def — так самый частый сценарий
// проходится одним Enter, как и в главном меню.
//
// Второе значение — false, если ввод закончился (закрытый tty, EOF);
// вызывающий в этом случае должен взять значение по умолчанию, а не считать
// это отказом от прогона: подменю уточняет настройку, а не выбирает тесты.
func Choose(title string, items []Choice, def int, in io.Reader) (int, bool) {
	if in == nil || len(items) == 0 {
		return def, false
	}
	Blank()
	Header(title)
	for i, it := range items {
		line := fmt.Sprintf(" %s) %s", Green(itoa(i+1)), it.Label)
		if i == def {
			line += Dim(" (default)")
		}
		if it.Note != "" {
			pad := min(44, Width/2) - visibleLen(line)
			if pad < 1 {
				pad = 1
			}
			line += strings.Repeat(" ", pad) + Dim(it.Note)
		}
		Line(line)
	}
	Divider()

	reader := bufio.NewReader(in)
	for {
		write(Yellow(fmt.Sprintf(" Select 1-%d [%d]: ", len(items), def+1)))
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			return def, false
		}
		choice := strings.TrimSpace(line)
		if choice == "" {
			return def, true
		}
		if n := atoi(choice); n >= 1 && n <= len(items) {
			return n - 1, true
		}
		Warn("enter a number from the list")
	}
}
