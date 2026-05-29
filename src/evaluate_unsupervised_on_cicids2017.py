"""
Evaluation des modeles non supervises sur le dataset supervise CIC-IDS2017.

Objectif: entrainer les modeles sans utiliser les labels, puis utiliser les labels
BENIGN/attaque uniquement pour evaluer la capacite des scores d'anomalie a separer
les deux classes.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    confusion_matrix, f1_score, matthews_corrcoef, precision_score,
    recall_score, roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

RANDOM_STATE = 42


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    return df


def load_cicids_subset(zip_path: Path, rows_per_file: int, max_benign: int, max_attack: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    parts, per_file = [], []
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            if not member.lower().endswith('.csv'):
                continue
            df = pd.read_csv(zf.open(member), nrows=rows_per_file, low_memory=False)
            df = clean(df)
            if 'Label' not in df.columns:
                continue
            df['Label'] = df['Label'].astype(str).str.strip()
            per_file.append({
                'file': member,
                'sampled_rows': int(len(df)),
                'attack_rows': int((df['Label'] != 'BENIGN').sum()),
                'benign_rows': int((df['Label'] == 'BENIGN').sum()),
            })
            parts.append(df)
    raw = pd.concat(parts, ignore_index=True)
    benign = raw[raw['Label'].eq('BENIGN')]
    attack = raw[raw['Label'].ne('BENIGN')]
    benign = benign.sample(n=min(max_benign, len(benign)), random_state=RANDOM_STATE)
    if len(attack) > max_attack:
        nlabels = max(1, attack['Label'].nunique())
        # Echantillonnage par famille d'attaque pour ne pas perdre toute la diversite.
        attack = attack.groupby('Label', group_keys=False).apply(
            lambda g: g.sample(n=min(len(g), max(100, max_attack // nlabels)), random_state=RANDOM_STATE)
        )
        if len(attack) > max_attack:
            attack = attack.sample(n=max_attack, random_state=RANDOM_STATE)
    subset = pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=RANDOM_STATE)
    return subset.reset_index(drop=True), pd.DataFrame(per_file)


def make_xy(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series, list[str]]:
    y = (df['Label'].astype(str).str.strip() != 'BENIGN').astype(int)
    X = df.drop(columns=['Label']).apply(pd.to_numeric, errors='coerce')
    keep = [c for c in X.columns if X[c].notna().mean() > 0.50 and X[c].nunique(dropna=True) > 1]
    return X[keep], y, keep


def normalize_score(score: np.ndarray) -> np.ndarray:
    score = np.asarray(score, dtype=float)
    lo, hi = np.nanmin(score), np.nanmax(score)
    if not np.isfinite(lo) or not np.isfinite(hi) or hi <= lo:
        return np.zeros_like(score, dtype=float)
    return (score - lo) / (hi - lo)


def threshold_by_train_rate(score_test: np.ndarray, train_attack_rate: float) -> np.ndarray:
    # On ne choisit pas le seuil avec les labels test. On marque comme anomalie la proportion
    # attendue d'attaques estimee sur le train supervise, uniquement pour calibrer le volume.
    q = max(0.001, min(0.999, 1.0 - float(train_attack_rate)))
    threshold = np.quantile(score_test, q)
    return (score_test >= threshold).astype(int)


def metrics(y_true, y_pred, y_score) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        'roc_auc': float(roc_auc_score(y_true, y_score)),
        'average_precision': float(average_precision_score(y_true, y_score)),
        'accuracy': float(accuracy_score(y_true, y_pred)),
        'balanced_accuracy': float(balanced_accuracy_score(y_true, y_pred)),
        'precision_attack': float(precision_score(y_true, y_pred, zero_division=0)),
        'recall_attack': float(recall_score(y_true, y_pred, zero_division=0)),
        'f1_attack': float(f1_score(y_true, y_pred, zero_division=0)),
        'mcc': float(matthews_corrcoef(y_true, y_pred)),
        'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp),
        'false_positive_rate': float(fp / (fp + tn)) if (fp + tn) else 0.0,
        'false_negative_rate': float(fn / (fn + tp)) if (fn + tp) else 0.0,
    }


def cluster_purity(y_true: pd.Series, clusters: np.ndarray) -> tuple[float, pd.DataFrame]:
    df = pd.DataFrame({'label': np.asarray(y_true), 'cluster': clusters})
    rows = []
    correct = 0
    for cl, g in df.groupby('cluster'):
        counts = g['label'].value_counts()
        maj = int(counts.idxmax())
        maj_count = int(counts.max())
        correct += maj_count
        rows.append({
            'cluster': int(cl),
            'rows': int(len(g)),
            'majority_label': 'ATTACK' if maj == 1 else 'BENIGN',
            'majority_count': maj_count,
            'attack_rate': float(g['label'].mean()),
        })
    return float(correct / len(df)), pd.DataFrame(rows).sort_values(['attack_rate', 'rows'], ascending=[False, False])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--zip', default='/mnt/data/archive.zip')
    parser.add_argument('--out', default='results_unsupervised_on_cicids2017')
    parser.add_argument('--rows-per-file', type=int, default=30000)
    parser.add_argument('--max-benign', type=int, default=5000)
    parser.add_argument('--max-attack', type=int, default=5000)
    args = parser.parse_args()

    out = Path(args.out)
    fig = out / 'figures'
    out.mkdir(parents=True, exist_ok=True)
    fig.mkdir(parents=True, exist_ok=True)

    df, per_file = load_cicids_subset(Path(args.zip), args.rows_per_file, args.max_benign, args.max_attack)
    per_file.to_csv(out / 'cicids2017_unsupervised_eval_files_sampled.csv', index=False)
    df[['Label']].value_counts().reset_index(name='rows').to_csv(out / 'cicids2017_unsupervised_eval_label_distribution.csv', index=False)

    X, y, keep = make_xy(df)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=RANDOM_STATE
    )
    train_attack_rate = float(y_train.mean())

    base_preprocess = [('imputer', SimpleImputer(strategy='median')), ('scaler', StandardScaler())]
    rows = []
    confusion_tables = {}

    # 1) Isolation Forest
    iso = Pipeline(base_preprocess + [('model', IsolationForest(n_estimators=100, contamination='auto', random_state=RANDOM_STATE, n_jobs=-1))])
    iso.fit(X_train)
    iso_raw = -iso.named_steps['model'].decision_function(iso[:-1].transform(X_test))
    iso_score = normalize_score(iso_raw)
    iso_pred = threshold_by_train_rate(iso_score, train_attack_rate)
    r = {'model': 'IsolationForest', 'train_mode': 'unlabeled_train_split', 'threshold_policy': 'top_train_attack_rate_on_test_scores', 'features_used': len(keep), 'train_rows': len(X_train), 'test_rows': len(X_test), 'train_attack_rate_for_threshold': train_attack_rate}
    r.update(metrics(y_test, iso_pred, iso_score)); rows.append(r)
    confusion_tables['IsolationForest'] = confusion_matrix(y_test, iso_pred, labels=[0,1])

    # 2) Local Outlier Factor en mode novelty pour pouvoir scorer le test.
    lof = Pipeline(base_preprocess + [('model', LocalOutlierFactor(n_neighbors=35, novelty=True, contamination='auto', n_jobs=-1))])
    lof.fit(X_train)
    lof_raw = -lof.named_steps['model'].decision_function(lof[:-1].transform(X_test))
    lof_score = normalize_score(lof_raw)
    lof_pred = threshold_by_train_rate(lof_score, train_attack_rate)
    r = {'model': 'LocalOutlierFactor', 'train_mode': 'unlabeled_train_split', 'threshold_policy': 'top_train_attack_rate_on_test_scores', 'features_used': len(keep), 'train_rows': len(X_train), 'test_rows': len(X_test), 'train_attack_rate_for_threshold': train_attack_rate}
    r.update(metrics(y_test, lof_pred, lof_score)); rows.append(r)
    confusion_tables['LocalOutlierFactor'] = confusion_matrix(y_test, lof_pred, labels=[0,1])

    # 3) K-Means comme modele non supervise de clustering; le score d'anomalie est la distance au centroide le plus proche.
    kmeans = Pipeline(base_preprocess + [('model', KMeans(n_clusters=8, n_init=10, random_state=RANDOM_STATE))])
    kmeans.fit(X_train)
    Xt = kmeans[:-1].transform(X_test)
    distances = kmeans.named_steps['model'].transform(Xt).min(axis=1)
    km_score = normalize_score(distances)
    km_pred = threshold_by_train_rate(km_score, train_attack_rate)
    r = {'model': 'KMeansDistance', 'train_mode': 'unlabeled_train_split', 'threshold_policy': 'top_train_attack_rate_on_test_scores', 'features_used': len(keep), 'train_rows': len(X_train), 'test_rows': len(X_test), 'train_attack_rate_for_threshold': train_attack_rate}
    r.update(metrics(y_test, km_pred, km_score)); rows.append(r)
    confusion_tables['KMeansDistance'] = confusion_matrix(y_test, km_pred, labels=[0,1])
    clusters = kmeans.named_steps['model'].predict(Xt)
    purity, cluster_table = cluster_purity(y_test, clusters)
    cluster_table.to_csv(out / 'kmeans_cluster_purity_table.csv', index=False)

    metrics_df = pd.DataFrame(rows).sort_values('roc_auc', ascending=False)
    metrics_df.to_csv(out / 'unsupervised_on_cicids2017_metrics.csv', index=False)
    for name, cm in confusion_tables.items():
        pd.DataFrame(cm, index=['true_BENIGN','true_ATTACK'], columns=['pred_BENIGN','pred_ATTACK']).to_csv(out / f'confusion_matrix_{name}.csv')

    summary = {
        'dataset': 'CIC-IDS2017',
        'purpose': 'evaluate unsupervised anomaly/clustering models with labels used only after scoring',
        'rows_total_used': int(len(df)),
        'train_rows': int(len(X_train)),
        'test_rows': int(len(X_test)),
        'features_used': len(keep),
        'train_attack_rate_for_threshold': train_attack_rate,
        'best_by_roc_auc': metrics_df.iloc[0].to_dict(),
        'kmeans_cluster_purity': purity,
        'methodological_note': 'labels are not used for fitting unsupervised models; they are used for final evaluation and threshold calibration volume.'
    }
    with open(out / 'unsupervised_on_cicids2017_summary.json', 'w') as f:
        json.dump(summary, f, indent=2)

    # Figures
    plt.figure(figsize=(7,4))
    plt.bar(metrics_df['model'], metrics_df['roc_auc'])
    plt.ylabel('ROC-AUC attaque')
    plt.title('Modeles non supervises evalues sur CIC-IDS2017')
    plt.xticks(rotation=15, ha='right')
    plt.tight_layout()
    plt.savefig(fig / 'unsupervised_on_cicids2017_roc_auc.png', dpi=180)
    plt.close()

    plt.figure(figsize=(7,4))
    plt.bar(metrics_df['model'], metrics_df['f1_attack'])
    plt.ylabel('F1 attaque apres seuillage')
    plt.title('F1 apres seuillage par taux attaque train')
    plt.xticks(rotation=15, ha='right')
    plt.tight_layout()
    plt.savefig(fig / 'unsupervised_on_cicids2017_f1.png', dpi=180)
    plt.close()

    score_long = pd.DataFrame({
        'IsolationForest': iso_score,
        'LocalOutlierFactor': lof_score,
        'KMeansDistance': km_score,
        'label': np.where(np.asarray(y_test)==1, 'ATTACK', 'BENIGN')
    })
    score_long.to_csv(out / 'unsupervised_on_cicids2017_test_scores.csv', index=False)

    best = metrics_df.iloc[0]
    md = f"""# Evaluation des modeles non supervises sur CIC-IDS2017

## Objectif

Cette experience inverse la logique habituelle du projet. Les modeles non supervises, utilises au depart sur le dataset Kaggle non labellise, sont appliques ici au dataset supervise CIC-IDS2017. Les labels CIC-IDS2017 ne sont pas utilises pendant l'apprentissage des modeles non supervises. Ils servent uniquement a evaluer, apres coup, si les scores d'anomalie separent correctement les flux BENIGN et les attaques.

## Protocole

- Dataset : CIC-IDS2017.
- Sous-ensemble utilise : {len(df)} lignes, dont {int(y.sum())} attaques et {int((1-y).sum())} BENIGN.
- Split : 75/25 stratifie.
- Train : {len(X_train)} lignes ; test : {len(X_test)} lignes.
- Variables numeriques conservees : {len(keep)}.
- Modeles testes : Isolation Forest, Local Outlier Factor en mode novelty, K-Means avec distance au centroide.
- Seuillage : les observations avec les plus hauts scores d'anomalie sont marquees comme attaques selon le taux d'attaque observe dans le train ({train_attack_rate:.4f}).

## Resultats

| Modele non supervise | ROC-AUC | Average precision | Balanced accuracy | Precision attaque | Rappel attaque | F1 attaque | MCC | FP/FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
"""
    for _, rr in metrics_df.iterrows():
        md += f"| {rr['model']} | {rr['roc_auc']:.4f} | {rr['average_precision']:.4f} | {rr['balanced_accuracy']:.4f} | {rr['precision_attack']:.4f} | {rr['recall_attack']:.4f} | {rr['f1_attack']:.4f} | {rr['mcc']:.4f} | {int(rr['fp'])}/{int(rr['fn'])} |\n"
    md += f"""
## Clustering K-Means

La purete globale des clusters K-Means par rapport au label binaire BENIGN/ATTACK est de **{purity:.4f}**. Cette mesure indique si les clusters regroupent naturellement des flux de meme type, meme si K-Means n'a pas acces aux labels pendant l'apprentissage.

## Interpretation

Le meilleur modele selon ROC-AUC est **{best['model']}** avec ROC-AUC = **{best['roc_auc']:.4f}** et Average Precision = **{best['average_precision']:.4f}**. Cela montre que les modeles non supervises peuvent etre evalues sur CIC-IDS2017 en utilisant les labels comme verite terrain apres coup. En revanche, les performances restent inferieures a celles des modeles supervises, car les modeles non supervises ne cherchent pas a apprendre explicitement la frontiere BENIGN/attaque. Leur role est plutot de produire un score d'anomalie utile pour la priorisation et l'orchestration.
"""
    (out / 'unsupervised_on_cicids2017_report.md').write_text(md, encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
