import json


def is_relevant_opk_report(report_dict):
    title = report_dict.get("title", "").lower()
    text = report_dict.get("text", "").lower()
    iocs = report_dict.get("iocs", {})

    # 1. чорний список
    blacklist = [
        "тренінг", "вебінар", "курс", "навчальний заклад", "університет",
        "освітн", "попередження щодо можливих", "дайджест", "меморандум"
    ]
    if any(bad_word in title or bad_word in text for bad_word in blacklist):
        return False

    # 2. критерій: обов'язкова наявність індикаторів
    network_ips = iocs.get("network", {}).get("ips", [])
    files_hashes = iocs.get("files", {}).get("hashes", [])
    host_raw_text = iocs.get("host", {}).get("raw_text", "")


    has_technical_data = len(network_ips) > 0 or len(files_hashes) > 0 or len(host_raw_text.strip()) > 30

    if not has_technical_data:
        return False

    # 3. білий список
    whitelist = ["опк", "оборон", "зсу", "військ", "міністерств", "силових", "армі", "fpv", "дрг", "соу",
                 "в/ч", "сил оборон", "збройн", "оборонно-промисл"]

    if not any(good_word in title or good_word in text for good_word in whitelist):
        return False

    return True


def main():
    # шляхи
    INPUT_FILE = 'cert_ua_reports.json'
    OUTPUT_FILE = 'opk_filtered_reports.json'

    print(f"Читання даних з {INPUT_FILE}...")
    try:
        with open(INPUT_FILE, 'r', encoding='utf-8') as f:
            all_reports = json.load(f)
    except FileNotFoundError:
        print(f"Помилка: Файл {INPUT_FILE} не знайдено.")
        return

    print(f"Знайдено статей до фільтрації: {len(all_reports)}")

    filtered_reports = [report for report in all_reports if is_relevant_opk_report(report)]

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
        json.dump(filtered_reports, f, ensure_ascii=False, indent=4)

    print(f"Залишилось після фільтрації: {len(filtered_reports)}")
    print(f"Датасет збережено у {OUTPUT_FILE}")


if __name__ == "__main__":
    main()