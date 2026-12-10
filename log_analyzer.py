import hashlib
import re

class LogAnalyzer:
    def __init__(self):
        pass

    # --- ЗАВДАННЯ 1: Аналізатор лог-файлів ---
    def analyze_log_file(self, log_file_path):
        status_codes = {}
        try:
            with open(log_file_path, 'r', encoding='utf-8') as file:
                for line in file:
                    match = re.search(r'"\s+(\d{3})\s+', line)
                    if match:
                        code = match.group(1)
                        status_codes[code] = status_codes.get(code, 0) + 1
        except FileNotFoundError:
            print(f"Помилка: файл {log_file_path} не знайдено.")
        except IOError:
            print(f"Помилка читання файлу {log_file_path}.")
        return status_codes

    # --- ЗАВДАННЯ 2: Генератор хешів файлів ---
    def generate_file_hashes(self, *file_paths):
        hashes_dict = {}
        for path in file_paths:
            try:
                with open(path, 'rb') as file:
                    file_content = file.read()
                    file_hash = hashlib.sha256(file_content).hexdigest()
                    hashes_dict[path] = file_hash
            except FileNotFoundError:
                print(f"Помилка: файл {path} не знайдено.")
            except IOError:
                print(f"Помилка читання файлу {path}.")
        return hashes_dict

    # --- ЗАВДАННЯ 3: Фільтрація IP-адрес ---
    def filter_ips(self, input_file_path, output_file_path, allowed_ips):
        ip_counts = {}
        try:
            with open(input_file_path, 'r', encoding='utf-8') as infile:
                for line in infile:
                    parts = line.split()
                    if parts:
                        ip = parts[0]
                        if ip in allowed_ips:
                            ip_counts[ip] = ip_counts.get(ip, 0) + 1

            with open(output_file_path, 'w', encoding='utf-8') as outfile:
                for ip, count in ip_counts.items():
                    outfile.write(f"{ip} - {count}\n")
            print(f"Результат записано у файл {output_file_path}")

        except FileNotFoundError:
            print(f"Помилка: вхідний файл {input_file_path} не знайдено.")
        except IOError:
            print(f"Помилка запису у файл {output_file_path}.")


# === БЛОК ПЕРЕВІРКИ ===
if __name__ == "__main__":
    analyzer = LogAnalyzer()

    print("--- ЗАВДАННЯ 1: Аналіз логів ---")
    log_path = "apache_logs.txt"
    result_codes = analyzer.analyze_log_file(log_path)
    if result_codes:
        print("Коди відповідей:", result_codes)

    print("\n--- ЗАВДАННЯ 2: Хеші файлів ---")
    with open("test_file.txt", "w") as f:
        f.write("Hello World")

    hashes = analyzer.generate_file_hashes(log_path, "test_file.txt", "not_exist.txt")
    for path, h in hashes.items():
        print(f"{path}: {h}")

    print("\n--- ЗАВДАННЯ 3: Фільтрація IP ---")
    allowed = ["83.149.9.216", "66.249.73.135", "93.114.45.13"]
    analyzer.filter_ips(log_path, "filtered_ips.txt", allowed)

    print("Вміст файлу filtered_ips.txt:")
    with open("filtered_ips.txt", "r") as f:
        print(f.read())
