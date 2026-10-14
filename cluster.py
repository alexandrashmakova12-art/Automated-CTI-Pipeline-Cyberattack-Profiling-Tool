import json
import re
import numpy as np
import matplotlib.pyplot as plt
import pandas as pd
import scipy.cluster.hierarchy as sch
from scipy.cluster.hierarchy import fcluster
from scipy.spatial.distance import squareform
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_distances


def clean_noise(text):
    """Видалення IoC, бо це заважає алгоритмам NLP"""
    text = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', ' ', text)
    text = re.sub(r'\b[A-Fa-f0-9]{32,64}\b', ' ', text)
    text = re.sub(r'\b\d+\b', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text


def build_attack_profiles(input_json, n_clusters=4):
    print("Завантаження датасету...")
    with open(input_json, 'r', encoding='utf-8') as f:
        data = json.load(f)

    df = pd.DataFrame(data)

    print("Очищення текстів від хешів та IP-адрес...")
    df['clean_text'] = df['text'].apply(clean_noise)
    texts = df['clean_text'].tolist()

    print(f"Обробка {len(texts)} звітів...")

    # 1. Векторизація тексту
    vectorizer = TfidfVectorizer(max_df=0.5, min_df=2, stop_words=None)
    X = vectorizer.fit_transform(texts)

    print(f"Розмірність матриці після очищення: {X.shape}")

    dist_matrix = cosine_distances(X)
    condensed_dist_matrix = squareform(dist_matrix)

    # Побудова дерева зв'язків за методом Уорда
    linkage_matrix = sch.linkage(condensed_dist_matrix, method='ward')

    labels = [title[:30] + '...' if len(title) > 30 else title for title in df['title'].tolist()]
    cluster_labels = fcluster(linkage_matrix, t=n_clusters, criterion='maxclust')
    df['cluster'] = cluster_labels

    terms = vectorizer.get_feature_names_out()

    mitre_mapping = {
        'rdp': 'T1021.001 (Remote Desktop Protocol)',
        'rar': 'T1560.001 (Archive via Utility)',
        'zip': 'T1560.001 (Archive via Utility)',
        'lnk': 'T1204.002 (Malicious File)',
        'powershell': 'T1059.001 (PowerShell)',
        'dll': 'T1574.002 (DLL Side-Loading)',
        'bat': 'T1059.003 (Windows Command Shell)',
        'hta': 'T1218.005 (Mshta)',
        'лист': 'T1566 (Phishing)',
        'python': 'T1059.006 (Python)',
        'vba': 'T1059.005 (Visual Basic)',
        'макрос': 'T1059.005 (Visual Basic)',
        'cmd': 'T1059.003 (Windows Command Shell)'
    }

    print("\n=== ПРОФІЛІ АТАК ТА МАПІНГ MITRE ATT&CK ===")
    unique_clusters = np.unique(cluster_labels)

    # Словник для збору технік у navigator
    navigator_techniques = {}
    cluster_colors = {1: '#e6194B', 2: '#3cb44b', 3: '#4363d8', 4: '#f58231'}

    for cluster_id in unique_clusters:
        cluster_indices = np.where(cluster_labels == cluster_id)[0]
        cluster_mean = X[cluster_indices].mean(axis=0)
        cluster_mean = np.array(cluster_mean).flatten()

        top_indices = cluster_mean.argsort()[::-1][:30]
        top_words = [terms[ind] for ind in top_indices]

        print(f"\nПрофіль {cluster_id}:")
        print("Ключові слова:", ", ".join(top_words[:12]))

        sample_titles = df[df['cluster'] == cluster_id]['title'].head(2).tolist()
        for title in sample_titles:
            print(f"  - {title}")

        detected_techniques = []
        for word in top_words:
            if word in mitre_mapping:
                tech_full = mitre_mapping[word]
                detected_techniques.append(f"{tech_full} (маркер: '{word}')")

                # Екстракція T-коду для navigator
                t_code_match = re.search(r'T\d{4}(?:\.\d{3})?', tech_full)
                if t_code_match:
                    t_code = t_code_match.group(0)
                    if t_code not in navigator_techniques:
                        navigator_techniques[t_code] = {
                            "profiles": set(),
                            "color": cluster_colors.get(cluster_id, '#ffffff'),
                            "markers": set()
                        }
                    navigator_techniques[t_code]["profiles"].add(str(cluster_id))
                    navigator_techniques[t_code]["markers"].add(word)

        if detected_techniques:
            for tech in set(detected_techniques):
                print(f"  [+] {tech}")
        else:
            print("  [-] Специфічних технік не знайдено")

    # === ГЕНЕРАЦІЯ JSON ДЛЯ MITRE ATT&CK NAVIGATOR ===
    layer_json = {
        "name": "Профілі атак на ОПК України (CERT-UA)",
        "versions": {"attack": "19", "navigator": "5.3.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Автоматично згенерований шар на основі ієрархічної кластеризації.",
        "layout": {
            "layout": "side",
            "showID": False,
            "showNotes": True,
            "expandedSubtechniques": "annotated"  # розгорнути всі техніки з коментарями
        },
        "techniques": []
    }

    # Збір унікальних базових технік (наприклад T1059 для T1059.001)
    parents = set()

    for t_code, data in navigator_techniques.items():
        profiles_str = ", ".join(data["profiles"])
        markers_str = ", ".join(data["markers"])
        color = data["color"] if len(data["profiles"]) == 1 else "#911eb4"

        layer_json["techniques"].append({
            "techniqueID": t_code,
            "color": color,
            "comment": f"Знайдено в Профілі: {profiles_str} | Маркери: {markers_str}",
            "enabled": True
        })

        # Якщо це підтехніка (має крапку), запам'ятати базову
        if "." in t_code:
            parents.add(t_code.split(".")[0])

    # розгорнути ті колонки зі знайденими техніками
    for parent in parents:
        layer_json["techniques"].append({
            "techniqueID": parent,
            "showSubtechniques": True
        })

    with open('mitre_opk_layer.json', 'w', encoding='utf-8') as f:
        json.dump(layer_json, f, ensure_ascii=False, indent=4)
    print("\n[V] Файл 'mitre_opk_layer.json' успішно згенеровано для MITRE ATT&CK Navigator.")
    plt.figure(figsize=(12, 8), dpi=300)
    dendrogram = sch.dendrogram(
        linkage_matrix,
        labels=labels,
        leaf_rotation=90,
        leaf_font_size=8,
    )

    plt.title('Ієрархічна кластеризація кібератак на ОПК')
    plt.xlabel('Індекс звіту CERT-UA')
    plt.ylabel('Косинусна відстань (Ward)')
    plt.tight_layout()
    plt.savefig('dendrogram_profiles.png', dpi=300)
    plt.show()


if __name__ == "__main__":
    INPUT_FILE = 'opk_filtered_reports.json'
    build_attack_profiles(INPUT_FILE, n_clusters=5)
