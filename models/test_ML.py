import pandas as pd
from machine_learning import train_model, test_model

X_train, y_train = train_model("../processed/processed.csv")

print("So mau Train:", len(X_train))
print("So nhan Train:", y_train.nunique())

test_data = pd.read_csv("../test.csv")

X_test = test_data.drop(columns=["Label"])
y_test = test_data["Label"]

dt_pred = test_model(
    X_test,
    "decision_tree.pkl"
)

print("\nDecision Tree:")
print(dt_pred.head())

rf_pred = test_model(
    X_test,
    "random_forest.pkl"
)

print("\nRandom Forest:")
print(rf_pred.head())


print("\nDa kiem tra xong hai mo hinh!")
