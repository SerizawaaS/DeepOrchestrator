from __future__ import annotations
import json, zipfile, re, os, textwrap
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, balanced_accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, average_precision_score, matthews_corrcoef, confusion_matrix
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
from sklearn.pipeline import Pipeline

RANDOM_STATE=42
BASE=Path('/mnt/data/v7_work/deepOrchestrator')
OUT=BASE/'results_transfer_inference'
FIG=OUT/'figures'
OUT.mkdir(exist_ok=True, parents=True); FIG.mkdir(exist_ok=True, parents=True)
CIC_ZIP=Path('/mnt/data/archive.zip')
KAGGLE_ZIP=Path('/mnt/data/archive (1)-1.zip')

def clean_cols(df):
    df=df.copy(); df.columns=[c.strip() for c in df.columns]; df.replace([np.inf,-np.inf], np.nan, inplace=True); return df

def read_cic_subset(rows_per_file=12000, max_benign=12000, max_attack=12000):
    parts=[]; files=[]
    with zipfile.ZipFile(CIC_ZIP) as z:
        for member in z.namelist():
            if not member.lower().endswith('.csv'): continue
            df=pd.read_csv(z.open(member), nrows=rows_per_file, low_memory=False)
            df=clean_cols(df)
            if 'Label' not in df.columns: continue
            df['Label']=df['Label'].astype(str).str.strip()
            files.append({'file': member, 'read_rows': len(df), 'attack_rows': int((df['Label']!='BENIGN').sum())})
            parts.append(df)
    raw=pd.concat(parts, ignore_index=True)
    benign=raw[raw['Label'].eq('BENIGN')]
    attack=raw[raw['Label'].ne('BENIGN')]
    benign=benign.sample(n=min(max_benign,len(benign)), random_state=RANDOM_STATE)
    attack=attack.sample(n=min(max_attack,len(attack)), random_state=RANDOM_STATE)
    df=pd.concat([benign,attack], ignore_index=True).sample(frac=1, random_state=RANDOM_STATE)
    return df.reset_index(drop=True), pd.DataFrame(files)

def cic_transfer_features(df):
    df=clean_cols(df)
    out=pd.DataFrame(index=df.index)
    mapping={
        'packet_length_mean':'Packet Length Mean',
        'packet_length_max':'Max Packet Length',
        'packet_length_min':'Min Packet Length',
        'packet_length_std':'Packet Length Std',
        'packet_length_variance':'Packet Length Variance',
        'average_packet_size':'Average Packet Size',
    }
    for new, old in mapping.items():
        out[new]=pd.to_numeric(df.get(old), errors='coerce')
    # Extra robust ratios derived from CIC features, then approximated on Kaggle when possible.
    out['length_range']=out['packet_length_max']-out['packet_length_min']
    out['std_to_mean']=out['packet_length_std']/(out['packet_length_mean'].abs()+1.0)
    return out

def kaggle_transfer_features(df):
    df=df.copy()
    length_col='Length'
    length=pd.to_numeric(df[length_col], errors='coerce')
    out=pd.DataFrame(index=df.index)
    out['packet_length_mean']=length
    out['packet_length_max']=length
    out['packet_length_min']=length
    out['packet_length_std']=0.0
    out['packet_length_variance']=0.0
    out['average_packet_size']=length
    out['length_range']=0.0
    out['std_to_mean']=0.0
    return out

def make_model(name):
    cls=RandomForestClassifier if name=='RandomForest' else ExtraTreesClassifier
    return Pipeline([('imputer', SimpleImputer(strategy='median')), ('model', cls(n_estimators=80, max_depth=None, min_samples_leaf=1, class_weight='balanced', n_jobs=-1, random_state=RANDOM_STATE))])

def metrics(y, pred, score):
    tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
    return {
      'accuracy': accuracy_score(y,pred), 'balanced_accuracy': balanced_accuracy_score(y,pred),
      'precision_attack': precision_score(y,pred,zero_division=0), 'recall_attack': recall_score(y,pred,zero_division=0),
      'f1_attack': f1_score(y,pred,zero_division=0), 'roc_auc': roc_auc_score(y,score),
      'average_precision': average_precision_score(y,score), 'mcc': matthews_corrcoef(y,pred),
      'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp)
    }

def load_kaggle(name, nrows=None):
    with zipfile.ZipFile(KAGGLE_ZIP) as z:
        df=pd.read_csv(z.open(name), nrows=nrows, low_memory=False)
    return df

def infer_dataset(model, df, dataset_name, max_save=50000):
    X=kaggle_transfer_features(df)
    proba=model.predict_proba(X)[:,1]
    pred=(proba>=0.50).astype(int)
    res=df.copy()
    res['supervised_pseudo_label']=np.where(pred==1,'ATTACK_PSEUDO','BENIGN_PSEUDO')
    res['supervised_attack_probability']=proba
    res['supervised_confidence']=np.maximum(proba,1-proba)
    res['confidence_level']=pd.cut(res['supervised_confidence'], [0,0.6,0.8,0.9,1.000001], labels=['low','medium','high','very_high'], include_lowest=True)
    # Relative ranking for unlabeled data. This is not a class label: it only says
    # which flows are highest according to the transferred supervised model.
    order=np.argsort(-proba, kind='mergesort')
    bands=np.array(['below_top_10_percent']*len(proba), dtype=object)
    n=len(proba)
    bands[order[:max(1, int(np.ceil(0.10*n)))]]='top_10_percent'
    bands[order[:max(1, int(np.ceil(0.05*n)))]]='top_5_percent'
    bands[order[:max(1, int(np.ceil(0.01*n)))]]='top_1_percent'
    res['supervised_relative_risk_band']=bands
    res['transfer_warning']='pseudo_label_not_ground_truth'
    # Save top and sample to avoid huge files
    top=res.sort_values('supervised_attack_probability', ascending=False).head(max_save)
    sample=res.head(max_save)
    top.to_csv(OUT/f'{dataset_name}_supervised_pseudo_labels_top.csv', index=False)
    sample.to_csv(OUT/f'{dataset_name}_supervised_pseudo_labels_sample.csv', index=False)
    summary={
        'dataset': dataset_name, 'rows_inferred': int(len(res)),
        'pseudo_attack_count': int((pred==1).sum()), 'pseudo_benign_count': int((pred==0).sum()),
        'pseudo_attack_rate': float((pred==1).mean()),
        'mean_attack_probability': float(np.mean(proba)), 'median_attack_probability': float(np.median(proba)),
        'p90_attack_probability': float(np.quantile(proba,.90)), 'p95_attack_probability': float(np.quantile(proba,.95)),
        'very_high_confidence_rate': float((res['confidence_level'].astype(str)=='very_high').mean()),
        'relative_top_1_percent_count': int((res['supervised_relative_risk_band']=='top_1_percent').sum()),
        'relative_top_5_percent_count': int((res['supervised_relative_risk_band']=='top_5_percent').sum()),
        'relative_top_10_percent_count': int((res['supervised_relative_risk_band']=='top_10_percent').sum()),
    }
    return res, summary

def main():
    cic, files=read_cic_subset()
    files.to_csv(OUT/'cicids2017_transfer_files_sampled.csv', index=False)
    X=cic_transfer_features(cic)
    y=(cic['Label'].astype(str).str.strip()!='BENIGN').astype(int)
    X_train,X_test,y_train,y_test=train_test_split(X,y,test_size=.25, stratify=y, random_state=RANDOM_STATE)
    cv=StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_STATE)
    scoring={'balanced_accuracy':'balanced_accuracy','precision':'precision','recall':'recall','f1':'f1','roc_auc':'roc_auc','average_precision':'average_precision'}
    rows=[]; models={}
    for name in ['RandomForest','ExtraTrees']:
        pipe=make_model(name)
        cvres=cross_validate(pipe, X_train, y_train, cv=cv, scoring=scoring, n_jobs=1)
        pipe.fit(X_train,y_train)
        pred=pipe.predict(X_test); score=pipe.predict_proba(X_test)[:,1]
        row={'model':name, 'train_rows':len(X_train), 'test_rows':len(X_test), 'features_used':X.shape[1]}
        for k in scoring: row[f'cv_mean_{k}']=float(cvres[f'test_{k}'].mean()); row[f'cv_std_{k}']=float(cvres[f'test_{k}'].std())
        row.update(metrics(y_test,pred,score))
        rows.append(row); models[name]=pipe
        cm=confusion_matrix(y_test,pred,labels=[0,1])
        pd.DataFrame(cm,index=['true_BENIGN','true_ATTACK'],columns=['pred_BENIGN','pred_ATTACK']).to_csv(OUT/f'confusion_matrix_transfer_{name}.csv')
    metrics_df=pd.DataFrame(rows)
    metrics_df.to_csv(OUT/'transfer_compatible_cicids2017_metrics.csv', index=False)
    best_name=metrics_df.sort_values('f1_attack',ascending=False).iloc[0]['model']
    best=models[best_name]
    # Infer both Kaggle files fully (moderate size)
    output1=load_kaggle('output1.csv')
    mid=load_kaggle('Midterm_53_group.csv')
    res1,sum1=infer_dataset(best, output1, 'kaggle_output1')
    res2,sum2=infer_dataset(best, mid, 'kaggle_midterm_53_group')
    # Indirect consistency with anomaly scores for output1 if present
    anom_path=BASE/'results_real_dataset/raw_pipeline_outputs_output1/anomaly_scores.csv'
    consistency={}
    if anom_path.exists():
        anom=pd.read_csv(anom_path)
        # infer on anomaly rows (same columns subset) so no need row alignment
        X_an=kaggle_transfer_features(anom)
        p=best.predict_proba(X_an)[:,1]
        anom=anom.copy(); anom['supervised_attack_probability']=p; anom['supervised_pseudo_label']=np.where(p>=.5,'ATTACK_PSEUDO','BENIGN_PSEUDO')
        anom['combined_hybrid_priority_score']=0.55*anom['ensemble_score']+0.45*anom['supervised_attack_probability']
        anom.sort_values('combined_hybrid_priority_score', ascending=False).head(1000).to_csv(OUT/'output1_hybrid_priority_top1000.csv', index=False)
        corr=float(pd.Series(p).corr(anom['ensemble_score'], method='spearman'))
        top_unsup=anom['ensemble_score']>=anom['ensemble_score'].quantile(.90)
        top_sup=p>=np.quantile(p,.90)
        agree_high=float((top_unsup & top_sup).sum()/max(1,top_unsup.sum()))
        pseudo_rate_top=float((anom.loc[top_unsup,'supervised_pseudo_label']=='ATTACK_PSEUDO').mean())
        pseudo_rate_all=float((anom['supervised_pseudo_label']=='ATTACK_PSEUDO').mean())
        consistency={'rows_compared':int(len(anom)), 'spearman_probability_vs_anomaly_score':corr, 'share_unsup_top10_also_sup_top10':agree_high, 'pseudo_attack_rate_in_unsup_top10':pseudo_rate_top, 'pseudo_attack_rate_all_compared':pseudo_rate_all, 'mean_combined_hybrid_priority_score_top1000':float(anom.sort_values('combined_hybrid_priority_score', ascending=False).head(1000)['combined_hybrid_priority_score'].mean())}
    summaries={'best_transfer_model':best_name, 'methodological_status':'indirect evaluation only on unlabeled Kaggle data: pseudo-labels are hypotheses, not ground truth', 'cicids2017_transfer_metrics': metrics_df.to_dict(orient='records'), 'kaggle_inference_summaries':[sum1,sum2], 'output1_unsupervised_supervised_consistency': consistency}
    with open(OUT/'transfer_inference_summary.json','w') as f: json.dump(summaries,f,indent=2)
    # tables and figures
    pd.DataFrame([sum1,sum2]).to_csv(OUT/'kaggle_transfer_inference_summary.csv', index=False)
    # figures
    figdata=pd.DataFrame([sum1,sum2])
    plt.figure(figsize=(7,4)); plt.bar(figdata['dataset'], figdata['pseudo_attack_rate']); plt.ylabel('Taux pseudo-attaque'); plt.xticks(rotation=20, ha='right'); plt.tight_layout(); plt.savefig(FIG/'pseudo_attack_rate_kaggle.png', dpi=180); plt.close()
    plt.figure(figsize=(7,4)); plt.hist(res1['supervised_attack_probability'], bins=40); plt.xlabel('Probabilite supervisee attaque'); plt.ylabel('Nombre de flux'); plt.title('Distribution - output1'); plt.tight_layout(); plt.savefig(FIG/'attack_probability_distribution_output1.png', dpi=180); plt.close()
    if consistency:
        anom=pd.read_csv(OUT/'output1_hybrid_priority_top1000.csv')
        plt.figure(figsize=(6,4)); plt.scatter(anom['ensemble_score'], anom['supervised_attack_probability'], s=8, alpha=.5); plt.xlabel('Score anomalie non supervise'); plt.ylabel('Probabilite attaque supervisee'); plt.tight_layout(); plt.savefig(FIG/'hybrid_score_scatter_top1000.png', dpi=180); plt.close()
    # markdown report
    m=metrics_df.set_index('model')
    md=f"""# Inférence supervisée sur les données non labélisées\n\n## Principe\n\nLe modèle supervisé est entraîné sur CIC-IDS2017, puis appliqué aux deux fichiers non labélisés du dataset Kaggle Network Traffic Dataset de Ravikumar Gattu. Comme les variables ne sont pas identiques, l'inférence utilise uniquement un sous-ensemble de variables transférables liées à la taille des paquets. Les sorties sont des pseudo-labels, pas des labels de vérité terrain.\n\n## Variables alignées\n\n- CIC-IDS2017 : Packet Length Mean, Max Packet Length, Min Packet Length, Packet Length Std, Packet Length Variance, Average Packet Size.\n- Kaggle : Length, projetée en mean/max/min/average ; std et variance fixées à 0 car chaque ligne est un paquet/événement simple.\n\n## Évaluation sur CIC-IDS2017 avec variables transférables\n\nMeilleur modèle de transfert : **{best_name}**.\n\n| Modèle | F1 attaque test | Rappel attaque | Précision attaque | ROC-AUC | MCC | FP/FN |\n|---|---:|---:|---:|---:|---:|---:|\n"""
    for _,r in metrics_df.iterrows():
        md+=f"| {r['model']} | {r['f1_attack']:.4f} | {r['recall_attack']:.4f} | {r['precision_attack']:.4f} | {r['roc_auc']:.4f} | {r['mcc']:.4f} | {int(r['fp'])}/{int(r['fn'])} |\n"
    md+=f"""\n## Résultats d'inférence sur Kaggle\n\n| Dataset Kaggle | Lignes inférées | Pseudo-attaques seuil 0.5 | Taux pseudo-attaque | Probabilité moyenne | Top 1% relatif | Top 5% relatif | Top 10% relatif |\n|---|---:|---:|---:|---:|---:|---:|---:|\n"""
    for s in [sum1,sum2]:
        md+=f"| {s['dataset']} | {s['rows_inferred']} | {s['pseudo_attack_count']} | {s['pseudo_attack_rate']:.4f} | {s['mean_attack_probability']:.4f} | {s['relative_top_1_percent_count']} | {s['relative_top_5_percent_count']} | {s['relative_top_10_percent_count']} |\n"
    if consistency:
        md+=f"""\n## Cohérence indirecte avec la branche non supervisée\n\nSur `output1.csv`, la comparaison est faite sur les 50 000 lignes déjà scorées par Isolation Forest + LOF.\n\n- Corrélation de Spearman entre probabilité supervisée et score d'anomalie : **{consistency['spearman_probability_vs_anomaly_score']:.4f}**.\n- Part des flux du top 10% non supervisé également dans le top 10% supervisé : **{consistency['share_unsup_top10_also_sup_top10']:.4f}**.\n- Taux de pseudo-attaque dans le top 10% non supervisé : **{consistency['pseudo_attack_rate_in_unsup_top10']:.4f}**.\n- Taux de pseudo-attaque global sur les lignes comparées : **{consistency['pseudo_attack_rate_all_compared']:.4f}**.\n\n## Interprétation\n\nL'inférence croisée montre une limite importante : au seuil absolu 0.5, aucun flux Kaggle n'est classé comme attaque. Cela indique que le transfert direct CIC-IDS2017 -> Kaggle est trop faible avec les seules variables communes disponibles. La sortie la plus utile n'est donc pas un label certain, mais un classement relatif de risque supervisé, combiné au score d'anomalie non supervisé. Un flux Kaggle est priorisé seulement lorsqu'il possède simultanément un score d'anomalie élevé et un rang supervisé élevé. Les pseudo-labels doivent rester des hypothèses de diagnostic, jamais une vérité terrain.\n"""
    (OUT/'transfer_inference_report.md').write_text(md, encoding='utf-8')
    print(json.dumps(summaries, indent=2)[:4000])

if __name__=='__main__': main()
