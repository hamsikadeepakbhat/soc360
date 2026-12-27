"""Our XGBoost baseline on Microsoft GUIDE (not the Kaggle notebook's code).
python train_guide.py sample_GUIDE_Train.csv sample_GUIDE_Test.csv"""
import sys,json,time,pandas as pd,xgboost as xgb
from sklearn.metrics import classification_report,confusion_matrix
from main import add_alert
LABELS=["BenignPositive","FalsePositive","TruePositive"]; KEY=["OrgId","IncidentId"]
def load(path):
    d=pd.read_csv(path,low_memory=False).dropna(subset=["IncidentGrade"])
    g=d.groupby(KEY)
    X=g.agg(evidence=("AlertId","size"),alerts=("AlertId","nunique"),detectors=("DetectorId","nunique"),detector=("DetectorId","first"),title=("AlertTitle","first"),
            entities=("EntityType","nunique"),devices=("DeviceId","nunique"),ips=("IpAddress","nunique"),accounts=("AccountSid","nunique"))
    X=X.join(pd.crosstab([d.OrgId,d.IncidentId],d.Category).add_prefix("cat_"))
    return X,g.IncidentGrade.first().map(LABELS.index)
X,y=load(sys.argv[1]); T,t=load(sys.argv[2])
T=T[~T.index.isin(X.index)]; t=t.loc[T.index]; T=T.reindex(columns=X.columns,fill_value=0)
m=xgb.XGBClassifier(n_estimators=200,max_depth=8,learning_rate=.1).fit(X,y)
pred,prob=m.predict(T),m.predict_proba(T)
print(classification_report(t,pred,labels=[0,1,2],target_names=LABELS))
print("Confusion matrix (rows=actual):\n",confusion_matrix(t,pred,labels=[0,1,2]))
top=T.head(100); contrib=m.get_booster().predict(xgb.DMatrix(top),pred_contribs=True)
for n,(idx,_) in enumerate(top.iterrows()):
    c=pred[n]; best=sorted(zip(X.columns,contrib[n][c][:-1]),key=lambda z:-abs(z[1]))[:3]
    add_alert(f"GUIDE incident {idx[1]}: {LABELS[c]}",f"Model prediction {LABELS[c]}, confidence {prob[n][c]:.0%}. Main factors: "+", ".join(f"{k} ({v:+.2f})" for k,v in best),
      "High" if c==2 else "Low",time.time(),source="GUIDE model prediction")
