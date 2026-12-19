import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

def train_model(file, test_size=0.2, features=None):

    # Doc du lieu
    data = pd.read_csv(file)

    # Tach Features va Label
    if features is None:
        features = [col for col in data.columns if col != "Label"]

    X = data[features]
    y = data["Label"]

    # Chia Train va Test
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=test_size,
        random_state=42,
        stratify=y
    )

    # Tao file train.csv
    train_data = X_train.copy()
    train_data["Label"] = y_train
    train_data.to_csv("../train.csv", index=False)

    # Tao file test.csv
    test_data = X_test.copy()
    test_data["Label"] = y_test
    test_data.to_csv("../test.csv", index=False)

    # Decision Tree
    dt_model = DecisionTreeClassifier(random_state=42)
    dt_model.fit(X_train, y_train)

    joblib.dump(
        {"model": dt_model, "features": features},
        "decision_tree.pkl"
    )

    # Random Forest
    rf_model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=1
    )
    rf_model.fit(X_train, y_train)

    joblib.dump(
        {"model": rf_model, "features": features},
        "random_forest.pkl"
    )

    print("Da train xong Decision Tree va Random Forest!")

    return X_train, y_train

def test_model(X, saved_model):

    # Doc model
    # saved_model = joblib.load(model_path)

    model = saved_model["model"]
    features = saved_model["features"]

    # Lay dung Features da dung khi train
    X = X[features]

    # Du doan
    y_pred = model.predict(X)

    return pd.Series(y_pred, index=X.index, name="Predicted_Label")
