import undetected_chromedriver as uc
from bs4 import BeautifulSoup
import time
import json
import contextlib
import re
import requests


def extract_clean_data(html_source):
    soup = BeautifulSoup(html_source, 'html.parser')
    title_tag = soup.find('p', class_='article-item__title-time-tags_padding')
    if not title_tag:
        title_tag = soup.find('h1') or soup.find('h2')
    title = title_tag.get_text(strip=True) if title_tag else "Без заголовка"

    article_body = soup.find('div', class_='ql-editor')
    if not article_body:
        article_body = soup.find('article') or soup

    raw_html_string = str(article_body)
    ips = list(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw_html_string)))
    sha256 = list(set(re.findall(r'\b[A-Fa-f0-9]{64}\b', raw_html_string)))
    md5 = list(set(re.findall(r'\b[A-Fa-f0-9]{32}\b', raw_html_string)))

    if article_body == soup:
        blocks = [tag.get_text(strip=True) for tag in article_body.find_all(['p', 'li'])
                  if len(tag.get_text(strip=True)) > 20 and "gov.ua" not in tag.get_text(strip=True)]
        full_text = "\n".join(blocks)
    else:
        full_text = article_body.get_text(separator="\n", strip=True)

    ioc_pattern = r'(індикатори кіберзагроз|індикатори компрометації|перелік індикаторів|мережеві індикатори)'
    matches = list(re.finditer(ioc_pattern, full_text, flags=re.IGNORECASE))

    description_text = full_text
    host_raw_text = ""

    if matches:
        last_match = matches[-1]
        description_text = full_text[:last_match.start()].strip()
        host_raw_text = full_text[last_match.end():].strip()

    description_text = description_text.replace('\n', ' ')

    structured_iocs = {
        "files": {"hashes": sha256 + md5},
        "network": {"ips": ips},
        "host": {"raw_text": host_raw_text}
    }

    return {
        "title": title,
        "text": description_text,
        "iocs": structured_iocs
    }


def fetch_cert_ua_reports(max_pages=45):
    dataset = []
    links = set()

    # збір посилань через API
    print("Початок збору посилань...")
    headers = {
        'accept': 'application/json, text/plain, */*',
        'accept-language': 'uk,en-US;q=0.9',
        'referer': 'https://cert.gov.ua/articles',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36'
    }

    for page in range(1, max_pages + 1):
        print(f"API: Запит на сторінку {page}...")
        url = f"https://cert.gov.ua/api/articles/all?page={page}&lang=uk"

        try:
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code != 200:
                print(f"Помилка {response.status_code} від сервера.")
                break

            data = response.json()

            # пошук списку
            items = []
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                for key, value in data.items():
                    if isinstance(value, list):
                        items = value
                        break

            if not items:
                print("Не вдалося знайти список статей.")
                print(f"Доступні ключі у JSON: {data.keys() if isinstance(data, dict) else type(data)}")
                break

            new_links_count = 0
            for item in items:
                article_id = item.get('id') or item.get('alias') or item.get('slug')

                if article_id:
                    full_url = f"https://cert.gov.ua/article/{article_id}"
                    if full_url not in links:
                        links.add(full_url)
                        new_links_count += 1
                else:
                    if new_links_count == 0:
                        print("Не знайдено ідентифікатор. Доступні поля:", item.keys())

            print(f"  > Знайдено нових посилань: {new_links_count}")

            if new_links_count == 0:
                break

        except Exception as e:
            print(f"Помилка API: {e}")
            break

        time.sleep(1)

    links = list(links)
    print(f"\nЗагалом унікальних посилань знайдено: {len(links)}")

    # збір текстів та індикаторів
    if not links:
        print("Посилання не зібрані. Завершення роботи.")
        return

    print("\nЗапуск браузера для збору текстів...")
    options = uc.ChromeOptions()
    driver = uc.Chrome(options=options, version_main=151)

    try:
        for i, link in enumerate(links, 1):
            print(f"[{i}/{len(links)}] Завантаження: {link}")
            driver.get(link)
            time.sleep(4)  # пауза для рендерингу

            report_data = extract_clean_data(driver.page_source)

            if report_data["text"]:
                report_data["url"] = link
                dataset.append(report_data)
                ioc_count = sum(len(v) if isinstance(v, list) else 1 for k, v in report_data["iocs"].items() if v)
                print(f"  > Збережено текст ({len(report_data['text'])} симв.)")

        # Збереження
        output_file = 'cert_ua_reports.json'
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(dataset, f, ensure_ascii=False, indent=4)

        print(f"\nГотово. Дані збережено у {output_file}")

    except Exception as e:
        print(f"Сталася помилка під час виконання: {e}")

    finally:
        with contextlib.suppress(Exception):
            driver.quit()


if __name__ == '__main__':
    # Всього сторінок 45, але для тесту 3
    fetch_cert_ua_reports(max_pages=29)