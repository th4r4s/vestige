"""Internationalization layer for the interactive wizard and report headers.

vestige's interactive mode walks an analyst through a short wizard (pick a
language, pick a source, enter a domain and crawl depth) and then renders a
results report. Every user-facing string in those two surfaces lives here so
the CLI, the wizard and the report modules can share one translation table.

Three languages are supported — English (the fallback), Russian and Turkish.
Every language sub-dict carries the *same* key set; :func:`t` resolves a key
for a language with graceful degradation (unknown language or missing key falls
back to English, then to the key itself) and optional ``str.format`` templating.
"""

from __future__ import annotations

import logging

log = logging.getLogger(__name__)

#: Supported language codes, in menu-display order. English is first and is the
#: universal fallback for :func:`t`.
LANGS = ("en", "ru", "tr")


#: One sub-dict per language in :data:`LANGS`. The key sets are IDENTICAL across
#: all three languages — :mod:`tests.unit.test_translations` enforces this. Technical
#: tokens (``CSV``, ``JSON``, ``domain``) are kept as-is where that reads
#: naturally rather than being force-translated.
TRANSLATIONS: dict[str, dict[str, str]] = {
    "en": {
        "app_tagline": "Archive-driven OSINT contact & identifier finder",
        "choose_language": "Choose language",
        "choose_source": "Choose a data source",
        "source_current": "Current live site",
        "source_archive": "Wayback Machine archive",
        "source_both": "Both (live site + archive)",
        "choose_categories": "What should we look for? (pick one or more)",
        "categories_hint": "Type numbers separated by commas (e.g. 1,3) — empty = all.",
        "enter_domain": "Enter a domain (e.g. example.com)",
        "enter_depth": "Enter crawl depth",
        "depth_hint": "Depth controls how many link levels to follow (range 0-10).",
        "invalid_choice": "Invalid choice, please try again.",
        "invalid_domain": "That doesn't look like a valid domain.",
        "scanning": "Scanning...",
        "scanning_current": "Scanning the live site...",
        "scanning_archive": "Scanning the Wayback Machine archive...",
        "done": "Done.",
        "results_title": "Results",
        "no_results": "No results found.",
        "cat_email": "Emails",
        "cat_phone": "Phone numbers",
        "cat_social": "Social profiles",
        "cat_crypto": "Crypto wallets",
        "cat_geo": "Locations (map coordinates)",
        "col_value": "Value",
        "col_first_seen": "First seen",
        "col_last_seen": "Last seen",
        "col_source": "Source",
        "col_role": "Role",
        "saved_csv": "Saved results to CSV.",
        "saved_json": "Saved results to JSON.",
        "count_found": "Found {n} result(s).",
        "press_enter": "Press Enter to continue...",
        "cancelled": "Cancelled.",
        "error_generic": "An error occurred: {err}",
        "hint_try_archive": "The live site returned little or nothing — it may be JavaScript-rendered, so its data isn't in the served HTML. Try the Wayback archive source; it often has what the live site hides.",
        "scan_summary": "{n} identifier(s) · {pages} page(s) · {secs}s",
        "arc_searching": "Searching",
        "arc_probe_desc": "Searching typical contact pages",
        "arc_querying": "[*] Querying CDX index ({descr}) for {target}…",
        "arc_descr_filtered": "filtered",
        "arc_descr_capped": "capped",
        "arc_descr_full": "full",
        "arc_cdx_returned": "        CDX returned {n} candidates, keeping {m} by relevance.",
        "arc_cdx_fallback": "        Falling back to probing only.",
        "arc_cdx_truncated": "        CDX hit its sub-budget at {n} candidates — proceeding so the fetcher gets its share of the timeout.",
        "arc_small_site": "[*] Small site detected ({pages} CDX pages) — counting exact captures…",
        "arc_skip_nonhtml": "[*] All {n} archived captures are non-HTML or non-200 — skipping the well-known probe.",
        "arc_skip_covered": "[*] Precise count: {n} captures, CDX returned {m} HTML pages — skipping the well-known probe.",
        "arc_escalate_broaden": "[*] No contacts in the first pass — broadening the URL filter for {domain}…",
        "arc_escalate_extend": "[*] No contacts in the first pass — extending the timeout to {t}s for {domain}…",
        "arc_plan": "[*] Plan: {rationale} | {timeout}, avg latency {avg}s/snapshot",
        "arc_timeout": "timeout {t}s",
        "arc_no_timeout": "no timeout",
        "arc_r_all": "--all forced: broad CDX scan (all HTML pages, no URL filter), up to {cap} snapshots",
        "arc_r_nocaptures": "Internet Archive has no captures for this domain",
        "arc_r_fits": "site fits the timeout ({total} ≤ {cap}) — broad CDX scan (all HTML pages, no URL filter)",
        "arc_r_filter_total": "contact-URL filter on; will fetch the top {cap} of {total} snapshots",
        "arc_r_filter": "contact-URL filter on; will fetch the top {cap} snapshots",
        "arc_r_broadened": "broadened: URL filter dropped after a zero-result first pass",
        "arc_r_extended": "extended: timeout +{t}s after a zero-result pass",
    },
    "ru": {
        "app_tagline": "Поиск контактов и идентификаторов по архивам (OSINT)",
        "choose_language": "Выберите язык",
        "choose_source": "Выберите источник данных",
        "source_current": "Текущий действующий сайт",
        "source_archive": "Архив Wayback Machine",
        "source_both": "Оба (действующий сайт + архив)",
        "choose_categories": "Что искать? (можно выбрать несколько)",
        "categories_hint": "Введите номера через запятую (например, 1,3) — пусто = всё.",
        "enter_domain": "Введите домен (например, example.com)",
        "enter_depth": "Введите глубину обхода",
        "depth_hint": "Глубина задаёт, сколько уровней ссылок обходить (диапазон 0-10).",
        "invalid_choice": "Неверный выбор, попробуйте ещё раз.",
        "invalid_domain": "Это не похоже на корректный домен.",
        "scanning": "Сканирование...",
        "scanning_current": "Сканирование действующего сайта...",
        "scanning_archive": "Сканирование архива Wayback Machine...",
        "done": "Готово.",
        "results_title": "Результаты",
        "no_results": "Ничего не найдено.",
        "cat_email": "Электронная почта",
        "cat_phone": "Телефоны",
        "cat_social": "Профили в соцсетях",
        "cat_crypto": "Криптокошельки",
        "cat_geo": "Локации (координаты на карте)",
        "col_value": "Значение",
        "col_first_seen": "Впервые замечено",
        "col_last_seen": "Последний раз замечено",
        "col_source": "Источник",
        "col_role": "Роль",
        "saved_csv": "Результаты сохранены в CSV.",
        "saved_json": "Результаты сохранены в JSON.",
        "count_found": "Найдено результатов: {n}.",
        "press_enter": "Нажмите Enter, чтобы продолжить...",
        "cancelled": "Отменено.",
        "error_generic": "Произошла ошибка: {err}",
        "hint_try_archive": "Действующий сайт вернул мало или ничего — возможно, он отрисовывается через JavaScript, и данных нет в отданном HTML. Попробуйте источник «Архив Wayback»: там часто есть то, что скрыто на живом сайте.",
        "scan_summary": "{n} идентификатор(ов) · {pages} страниц · {secs} с",
        "arc_searching": "Поиск",
        "arc_probe_desc": "Поиск типичных страниц контактов",
        "arc_querying": "[*] Запрос CDX-индекса ({descr}) для {target}…",
        "arc_descr_filtered": "с фильтром",
        "arc_descr_capped": "с лимитом",
        "arc_descr_full": "полный",
        "arc_cdx_returned": "        CDX вернул {n} кандидатов, оставлено {m} по релевантности.",
        "arc_cdx_fallback": "        Переход только к зондированию.",
        "arc_cdx_truncated": "        CDX достиг суб-бюджета на {n} кандидатах — продолжаем, чтобы у загрузчика осталось время.",
        "arc_small_site": "[*] Обнаружен небольшой сайт ({pages} CDX-страниц) — точный подсчёт снимков…",
        "arc_skip_nonhtml": "[*] Все {n} архивных снимков не HTML или не 200 — зондирование пропущено.",
        "arc_skip_covered": "[*] Точный подсчёт: {n} снимков, CDX вернул {m} HTML-страниц — зондирование пропущено.",
        "arc_escalate_broaden": "[*] На первом проходе контактов нет — расширяю URL-фильтр для {domain}…",
        "arc_escalate_extend": "[*] На первом проходе контактов нет — увеличиваю таймаут до {t} с для {domain}…",
        "arc_plan": "[*] План: {rationale} | {timeout}, средняя задержка {avg} с/снимок",
        "arc_timeout": "таймаут {t} с",
        "arc_no_timeout": "без таймаута",
        "arc_r_all": "--all принудительно: широкое CDX-сканирование (все HTML-страницы, без URL-фильтра), до {cap} снимков",
        "arc_r_nocaptures": "в Internet Archive нет снимков для этого домена",
        "arc_r_fits": "сайт укладывается в таймаут ({total} ≤ {cap}) — широкое CDX-сканирование (все HTML-страницы, без URL-фильтра)",
        "arc_r_filter_total": "фильтр контактных URL включён; будут загружены топ-{cap} из {total} снимков",
        "arc_r_filter": "фильтр контактных URL включён; будут загружены топ-{cap} снимков",
        "arc_r_broadened": "расширено: URL-фильтр снят после нулевого первого прохода",
        "arc_r_extended": "продлено: таймаут +{t} с после нулевого прохода",
    },
    "tr": {
        "app_tagline": "Arşiv tabanlı OSINT iletişim ve kimlik bulucu",
        "choose_language": "Dil seçin",
        "choose_source": "Bir veri kaynağı seçin",
        "source_current": "Mevcut canlı site",
        "source_archive": "Wayback Machine arşivi",
        "source_both": "Her ikisi de (canlı site + arşiv)",
        "choose_categories": "Neleri arayalım? (birden fazla seçebilirsiniz)",
        "categories_hint": "Numaraları virgülle yazın (örn. 1,3) — boş = hepsi.",
        "enter_domain": "Bir alan adı girin (örn. example.com)",
        "enter_depth": "Tarama derinliğini girin",
        "depth_hint": "Derinlik, kaç bağlantı seviyesinin izleneceğini belirler (aralık 0-10).",
        "invalid_choice": "Geçersiz seçim, lütfen tekrar deneyin.",
        "invalid_domain": "Bu geçerli bir alan adı gibi görünmüyor.",
        "scanning": "Taranıyor...",
        "scanning_current": "Canlı site taranıyor...",
        "scanning_archive": "Wayback Machine arşivi taranıyor...",
        "done": "Tamamlandı.",
        "results_title": "Sonuçlar",
        "no_results": "Sonuç bulunamadı.",
        "cat_email": "E-postalar",
        "cat_phone": "Telefon numaraları",
        "cat_social": "Sosyal medya profilleri",
        "cat_crypto": "Kripto cüzdanları",
        "cat_geo": "Konumlar (harita koordinatları)",
        "col_value": "Değer",
        "col_first_seen": "İlk görülme",
        "col_last_seen": "Son görülme",
        "col_source": "Kaynak",
        "col_role": "Rol",
        "saved_csv": "Sonuçlar CSV olarak kaydedildi.",
        "saved_json": "Sonuçlar JSON olarak kaydedildi.",
        "count_found": "{n} sonuç bulundu.",
        "press_enter": "Devam etmek için Enter'a basın...",
        "cancelled": "İptal edildi.",
        "error_generic": "Bir hata oluştu: {err}",
        "hint_try_archive": "Canlı site az veri döndürdü veya hiç döndürmedi — muhtemelen JavaScript ile render ediliyor, bu yüzden veriler HTML'de yok. Wayback arşivi kaynağını deneyin; canlı sitenin gizlediği veriler çoğu zaman orada bulunur.",
        "scan_summary": "{n} identifier · {pages} sayfa · {secs} sn",
        "arc_searching": "Aranıyor",
        "arc_probe_desc": "Tipik iletişim sayfaları aranıyor",
        "arc_querying": "[*] {target} için CDX index sorgulanıyor ({descr})…",
        "arc_descr_filtered": "filtreli",
        "arc_descr_capped": "sınırlı",
        "arc_descr_full": "tam",
        "arc_cdx_returned": "        CDX {n} aday döndürdü, alaka ile {m} tutuldu.",
        "arc_cdx_fallback": "        Yalnızca prob taramasına geçiliyor.",
        "arc_cdx_truncated": "        CDX alt-bütçesine {n} adayda ulaştı — getirici zamandan pay alsın diye devam ediliyor.",
        "arc_small_site": "[*] Küçük site algılandı ({pages} CDX sayfası) — tam anlık sayısı hesaplanıyor…",
        "arc_skip_nonhtml": "[*] Arşivlenen {n} anlık görüntünün tümü HTML/200 değil — tipik-sayfa probu atlanıyor.",
        "arc_skip_covered": "[*] Kesin sayı: {n} anlık, CDX {m} HTML sayfası döndürdü — tipik-sayfa probu atlanıyor.",
        "arc_escalate_broaden": "[*] İlk geçişte iletişim yok — {domain} için URL filtresi genişletiliyor…",
        "arc_escalate_extend": "[*] İlk geçişte iletişim yok — {domain} için zaman aşımı {t}s'ye çıkarılıyor…",
        "arc_plan": "[*] Plan: {rationale} | {timeout}, ort. gecikme {avg}s/anlık",
        "arc_timeout": "zaman aşımı {t}s",
        "arc_no_timeout": "zaman aşımı yok",
        "arc_r_all": "--all zorlandı: geniş CDX taraması (tüm HTML sayfaları, URL filtresi yok), en fazla {cap} anlık",
        "arc_r_nocaptures": "Internet Archive'da bu alan adı için anlık görüntü yok",
        "arc_r_fits": "site zaman aşımına sığıyor ({total} ≤ {cap}) — geniş CDX taraması (tüm HTML sayfaları, URL filtresi yok)",
        "arc_r_filter_total": "iletişim-URL filtresi açık; {total} anlık içinden en iyi {cap} çekilecek",
        "arc_r_filter": "iletişim-URL filtresi açık; en iyi {cap} anlık çekilecek",
        "arc_r_broadened": "genişletildi: sıfır-sonuçlu ilk geçişten sonra URL filtresi kaldırıldı",
        "arc_r_extended": "uzatıldı: sıfır-sonuçlu geçişten sonra zaman aşımı +{t}s",
    },
}


def available_languages() -> tuple[str, ...]:
    """Return the supported language codes in display order."""
    return LANGS


def t(lang: str, key: str, **kwargs: object) -> str:
    """Look up a translated string, with graceful fallbacks and templating.

    Resolution order:

    1. ``TRANSLATIONS[lang][key]`` if ``lang`` is known and carries ``key``.
    2. Otherwise the English string for ``key`` (fallback language).
    3. Otherwise ``key`` itself — so a missing string is at least identifiable
       on screen rather than raising.

    If ``kwargs`` are supplied the resolved string is ``str.format``-ed with
    them. A malformed template (a placeholder with no matching kwarg) degrades
    to the unformatted string instead of raising ``KeyError``/``IndexError``.
    """
    table = TRANSLATIONS.get(lang)
    if table is not None and key in table:
        text = table[key]
    else:
        text = TRANSLATIONS["en"].get(key, key)

    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, IndexError):
            log.debug("translation format failed for lang=%s key=%s", lang, key)
            return text
    return text
