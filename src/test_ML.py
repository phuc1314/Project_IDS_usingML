import pandas as pd
import joblib
from machine_learning import train_model, test_model

dt_model = joblib.load("decision_tree.pkl")
rf_model = joblib.load("random_forest.pkl")

X_train, y_train = train_model("../processed/processed.csv")

print("So mau Train:", len(X_train))
print("So nhan Train:", y_train.nunique())

test_data = pd.read_csv("../test.csv")

X_test = test_data.drop(columns=["Label"])
y_test = test_data["Label"]

dt_pred = test_model(
    X_test,
    dt_model
)

print("\nDecision Tree:")
print(dt_pred.head())

rf_pred = test_model(
    X_test,
    rf_model
)

print("\nRandom Forest:")
print(rf_pred.head())


print("\nDa kiem tra xong hai mo hinh!")
