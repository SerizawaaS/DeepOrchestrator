"""
Evaluation supervisee CICIDS2017 pour le projet DeepOrchestrator.

Fonctions principales:
- profil complet de la distribution des labels dans le dataset CIC-IDS2017;
- construction d'un sous-ensemble reproductible pour garder l'experience rapide;
- split train/test stratifie 75/25;
- deux algorithmes supervises: Random Forest et Extra Trees;
- validation croisee stratifiee 3-fold sur le train;
- recherche d'hyperparametres sur n_estimators, max_depth, min_samples_leaf;
- calcul des metriques: accuracy, balanced accuracy, precision, recall, F1,
  specificite, NPV, FPR, FNR, MCC, ROC-AUC, average precision, matrice de confusion.

Exemple:
python src/supervised_classification_cicids2017.py --zip data/supervised_cicids2017/raw_archive/archive_supervised_cicids2017.zip --out results_supervised_cicids2017
"""
from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    classification_report, confusion_matrix, f1_score, matthews_corrcoef,
    precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.pipeline import Pipeline

RANDOM_STATE = 42


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    return df


def profile_labels(zip_path: Path, chunksize: int = 100000) -> tuple[pd.DataFrame, pd.DataFrame]:
    counts: dict[str, int] = {}
    files = []
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            if not member.lower().endswith('.csv'):
                continue
            rows = 0
            for chunk in pd.read_csv(zf.open(member), chunksize=chunksize, low_memory=False):
                chunk = clean(chunk)
                if 'Label' not in chunk.columns:
                    continue
                labels = chunk['Label'].astype(str).str.strip()
                rows += len(chunk)
                for label, nb in labels.value_counts().items():
                    counts[label] = counts.get(label, 0) + int(nb)
            files.append({'file': member, 'rows': rows})
    label_df = pd.DataFrame([{'label': k, 'rows': v} for k, v in counts.items()])
    label_df = label_df.sort_values('rows', ascending=False).reset_index(drop=True)
    label_df['type'] = np.where(label_df['label'].eq('BENIGN'), 'normal', 'attaque')
    return label_df, pd.DataFrame(files)


def load_modeling_subset(zip_path: Path, rows_per_file: int, max_benign: int, max_attack: int) -> tuple[pd.DataFrame, pd.DataFrame]:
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
                'sampled_rows_for_modeling': len(df),
                'attack_rows_in_sample': int((df['Label'] != 'BENIGN').sum()),
            })
            parts.append(df)
    raw = pd.concat(parts, ignore_index=True)
    benign = raw[raw['Label'].eq('BENIGN')]
    attack = raw[raw['Label'].ne('BENIGN')]
    benign = benign.sample(n=min(max_benign, len(benign)), random_state=RANDOM_STATE)
    if len(attack) > max_attack:
        nlabels = max(1, attack['Label'].nunique())
        attack = attack.groupby('Label', group_keys=False).apply(
            lambda g: g.sample(n=min(len(g), max(300, max_attack // nlabels)), random_state=RANDOM_STATE)
        )
    subset = pd.concat([benign, attack], ignore_index=True).sample(frac=1, random_state=RANDOM_STATE)
    return subset.reset_index(drop=True), pd.DataFrame(per_file)


def make_model(name: str, p: dict) -> Pipeline:
    cls = RandomForestClassifier if name == 'RandomForest' else ExtraTreesClassifier
    kwargs = dict(
        n_estimators=p['n_estimators'], max_depth=p['max_depth'], min_samples_leaf=p['min_samples_leaf'],
        n_jobs=-1, random_state=RANDOM_STATE,
        class_weight='balanced_subsample' if name == 'RandomForest' else 'balanced',
    )
    return Pipeline([('imputer', SimpleImputer(strategy='median')), ('model', cls(**kwargs))])


def metrics(y_true, y_pred, y_score) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        'accuracy': accuracy_score(y_true, y_pred),
        'balanced_accuracy': balanced_accuracy_score(y_true, y_pred),
        'precision_attack': precision_score(y_true, y_pred, zero_division=0),
        'recall_attack': recall_score(y_true, y_pred, zero_division=0),
        'f1_attack': f1_score(y_true, y_pred, zero_division=0),
        'specificity_benign': tn / (tn + fp) if (tn + fp) else 0,
        'npv_benign': tn / (tn + fn) if (tn + fn) else 0,
        'false_positive_rate': fp / (fp + tn) if (fp + tn) else 0,
        'false_negative_rate': fn / (fn + tp) if (fn + tp) else 0,
        'mcc': matthews_corrcoef(y_true, y_pred),
        'roc_auc': roc_auc_score(y_true, y_score),
        'average_precision': average_precision_score(y_true, y_score),
        'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--zip', default='data/supervised_cicids2017/raw_archive/archive_supervised_cicids2017.zip')
    parser.add_argument('--out', default='results_supervised_cicids2017')
    parser.add_argument('--rows-per-file', type=int, default=30000)
    parser.add_argument('--max-benign', type=int, default=6000)
    parser.add_argument('--max-attack', type=int, default=6000)
    args = parser.parse_args()

    zip_path, out = Path(args.zip), Path(args.out)
    fig_dir = out / 'figures'
    out.mkdir(parents=True, exist_ok=True)
    fig_dir.mkdir(parents=True, exist_ok=True)

    label_df, file_df = profile_labels(zip_path)
    label_df.to_csv(out / 'label_distribution.csv', index=False)
    file_df.to_csv(out / 'files_profile.csv', index=False)
    df, subset_files = load_modeling_subset(zip_path, args.rows_per_file, args.max_benign, args.max_attack)
    subset_files.to_csv(out / 'files_modeling_subset.csv', index=False)

    y = (df['Label'] != 'BENIGN').astype(int)
    X = df.drop(columns=['Label']).apply(pd.to_numeric, errors='coerce')
    keep = [c for c in X.columns if X[c].notna().mean() > 0.50 and X[c].nunique(dropna=True) > 1]
    X = X[keep]
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=RANDOM_STATE, stratify=y)

    scoring = {'accuracy': 'accuracy', 'balanced_accuracy': 'balanced_accuracy', 'precision': 'precision',
               'recall': 'recall', 'f1': 'f1', 'roc_auc': 'roc_auc', 'average_precision': 'average_precision'}
    cv = StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_STATE)
    param_sets = {
        'RandomForest': [
            {'n_estimators': 40, 'max_depth': None, 'min_samples_leaf': 1},
            {'n_estimators': 60, 'max_depth': 14, 'min_samples_leaf': 2},
        ],
        'ExtraTrees': [
            {'n_estimators': 50, 'max_depth': None, 'min_samples_leaf': 1},
            {'n_estimators': 80, 'max_depth': 14, 'min_samples_leaf': 2},
        ],
    }

    cv_rows, final_rows = [], []
    for name, plist in param_sets.items():
        best_p, best_f1, best_cv = None, -1, None
        for p in plist:
            pipe = make_model(name, p)
            res = cross_validate(pipe, X_train, y_train, cv=cv, scoring=scoring, n_jobs=1)
            row = {'model_name': name, 'params': json.dumps(p)}
            for key in scoring:
                row[f'mean_test_{key}'] = float(res[f'test_{key}'].mean())
            row['std_test_f1'] = float(res['test_f1'].std())
            cv_rows.append(row)
            if row['mean_test_f1'] > best_f1:
                best_p, best_f1, best_cv = p, row['mean_test_f1'], row
        pipe = make_model(name, best_p)
        pipe.fit(X_train, y_train)
        pred = pipe.predict(X_test)
        score = pipe.predict_proba(X_test)[:, 1]
        row = {'model': name, 'best_params': json.dumps(best_p), 'cv_best_f1_mean': best_f1,
               'cv_best_f1_std': best_cv['std_test_f1'], 'train_rows': len(X_train),
               'test_rows': len(X_test), 'features_used': len(keep)}
        row.update(metrics(y_test, pred, score))
        final_rows.append(row)
        cm = confusion_matrix(y_test, pred, labels=[0, 1])
        pd.DataFrame(cm, index=['true_BENIGN', 'true_ATTACK'], columns=['pred_BENIGN', 'pred_ATTACK']).to_csv(out / f'confusion_matrix_{name}.csv')
        pd.DataFrame(classification_report(y_test, pred, target_names=['BENIGN', 'ATTACK'], output_dict=True, zero_division=0)).T.to_csv(out / f'classification_report_{name}.csv')
        if name == 'RandomForest':
            pd.DataFrame(cm, index=['true_BENIGN', 'true_ATTACK'], columns=['pred_BENIGN', 'pred_ATTACK']).to_csv(out / 'confusion_matrix_binary.csv')
            plt.figure(figsize=(5, 4)); plt.imshow(cm); plt.xticks([0,1], ['BENIGN','ATTACK']); plt.yticks([0,1], ['BENIGN','ATTACK'])
            for i in range(2):
                for j in range(2): plt.text(j, i, str(cm[i, j]), ha='center', va='center')
            plt.xlabel('Prediction'); plt.ylabel('Vrai label'); plt.title('Matrice de confusion Random Forest'); plt.tight_layout(); plt.savefig(fig_dir / 'supervised_confusion_matrix.png', dpi=180); plt.close()
            imps = pd.DataFrame({'feature': keep, 'importance': pipe.named_steps['model'].feature_importances_}).sort_values('importance', ascending=False).head(15)
            imps.to_csv(out / 'top_feature_importances.csv', index=False)
            plt.figure(figsize=(8,5)); plt.barh(imps['feature'][::-1], imps['importance'][::-1]); plt.xlabel('Importance Random Forest'); plt.title('Variables les plus discriminantes'); plt.tight_layout(); plt.savefig(fig_dir / 'supervised_feature_importance.png', dpi=180); plt.close()

    cvdf = pd.DataFrame(cv_rows)
    cvdf['rank_test_f1'] = cvdf.groupby('model_name')['mean_test_f1'].rank(ascending=False, method='min').astype(int)
    cvdf.sort_values(['model_name', 'rank_test_f1']).to_csv(out / 'cv_grid_results.csv', index=False)
    metrics_df = pd.DataFrame(final_rows).sort_values('f1_attack', ascending=False)
    metrics_df.to_csv(out / 'supervised_metrics_all_models.csv', index=False)
    metrics_df.to_json(out / 'supervised_metrics_all_models.json', orient='records', indent=2)

    full = int(label_df['rows'].sum())
    benign_full = int(label_df.loc[label_df['label'].eq('BENIGN'), 'rows'].iloc[0])
    best = metrics_df.iloc[0].to_dict()
    best.update({'dataset': 'CIC-IDS2017', 'full_rows': full, 'full_benign_rows': benign_full,
                 'full_attack_rows': full - benign_full, 'attack_ratio': (full - benign_full) / full,
                 'sample_rows_used': len(df), 'modeling_note': f'capped subset from first {args.rows_per_file} rows per CSV'})
    pd.DataFrame([best]).to_csv(out / 'supervised_metrics.csv', index=False)
    (out / 'supervised_metrics.json').write_text(json.dumps(best, indent=2), encoding='utf-8')

    plt.figure(figsize=(10, 5)); plt.bar(label_df['label'], label_df['rows']); plt.yscale('log'); plt.xticks(rotation=35, ha='right'); plt.ylabel('Nombre de flux (echelle log)'); plt.title('Distribution des labels CICIDS2017'); plt.tight_layout(); plt.savefig(fig_dir / 'supervised_label_distribution.png', dpi=180); plt.close()
    ax = metrics_df.set_index('model')[['accuracy','balanced_accuracy','precision_attack','recall_attack','f1_attack','roc_auc']].plot(kind='bar', figsize=(9,5))
    ax.set_ylim(0.95, 1.001); ax.set_ylabel('Score'); ax.set_title('Comparaison des modeles supervises sur le test'); plt.xticks(rotation=0); plt.tight_layout(); plt.savefig(fig_dir / 'supervised_models_comparison.png', dpi=180); plt.close()

    report = ['# Partie supervisee CICIDS2017', f'- Lignes totales profilees: {full:,}',
              f'- BENIGN: {benign_full:,}; attaques: {full-benign_full:,} ({(full-benign_full)/full:.1%})',
              f'- Echantillon supervise utilise: {len(df):,}; train={len(X_train):,}; test={len(X_test):,}; variables={len(keep)}',
              '- Split: train/test stratifie 75/25, random_state=42.',
              '- Validation croisee: StratifiedKFold 3 folds sur le train uniquement.',
              '- Recherche hyperparametres: n_estimators, max_depth, min_samples_leaf.',
              '\n## Resultats test',
              metrics_df[['model','accuracy','balanced_accuracy','precision_attack','recall_attack','f1_attack','roc_auc','average_precision','mcc','best_params']].to_markdown(index=False)]
    (out / 'supervised_report.md').write_text('\n'.join(report), encoding='utf-8')
    print(metrics_df.to_string())


if __name__ == '__main__':
    main()
