import pandas as pd
import numpy as np
from pathlib import Path


def preprocessing_train(folder_path, output, benign_ratio=0.5, chunk_size=50000):

    files = sorted(Path(folder_path).glob("*.csv"))

    if not files:
        raise FileNotFoundError("Không tìm thấy file CSV!")

    seen = set()
    first_chunk = True
    rng = np.random.default_rng(42)

    for file in files:

        for df in pd.read_csv(file, chunksize=chunk_size, encoding="latin1"):

            # 1. Xóa khoảng trắng trong tên cột
            df.columns = df.columns.str.strip()

            # 2. Xóa cột đặc trưng trùng lặp
            df = df.drop(columns=["Fwd Header Length.1"], errors="ignore")

            # 3. Chuẩn hóa Label Web Attack
            df["Label"] = df["Label"].str.strip()

            for attack in ["Brute Force", "XSS", "SQL Injection"]:

                df["Label"] = df["Label"].str.replace(
                    rf"^Web Attack.*{attack}$",
                    f"Web Attack - {attack}",
                    regex=True,
                    case=False
                )

            # 4. Chuyển Inf và -Inf thành NaN
            df = df.replace([np.inf, -np.inf], np.nan)

            # 5. Xóa dòng chứa NaN
            df = df.dropna()

            # 6. Thống nhất kiểu dữ liệu của các features
            features = df.columns.drop("Label")

            df[features] = df[features].astype("float64")

            # 7. Tạo mã hash cho từng dòng
            hashes = pd.util.hash_pandas_object(df, index=False)

            # 8. Loại bỏ các dòng trùng lặp
            keep = []

            for h in hashes:

                if h in seen:
                    keep.append(False)

                else:
                    seen.add(h)
                    keep.append(True)

            df = df.loc[keep]

            # 9. Tách BENIGN và Attack
            benign = df[df["Label"] == "BENIGN"]
            attack = df[df["Label"] != "BENIGN"]

            # 10. Giảm số lượng mẫu BENIGN
            benign = benign.sample(
                frac=benign_ratio,
                random_state=rng
            )

            # 11. Gộp dữ liệu trong chunk hiện tại
            df = pd.concat([benign, attack], ignore_index=True)

            # 12. Ghi dữ liệu vào file output
            df.to_csv(
                output,
                mode="w" if first_chunk else "a",
                header=first_chunk,
                index=False
            )

            first_chunk = False
def preprocessing_predict(file, required_features, chunk_size=50000):

    has_valid_data = False

    for df in pd.read_csv(
        file,
        chunksize=chunk_size,
        encoding="latin1"
    ):

        # 1. Xóa khoảng trắng trong tên cột
        df.columns = df.columns.str.strip()

        # 2. Xóa cột đặc trưng trùng lặp
        df = df.drop(
            columns=["Fwd Header Length.1"],
            errors="ignore"
        )

        # 3. Kiểm tra features còn thiếu
        missing_features = []
        
        for feature in required_features:
            if feature not in df.columns:
                missing_features.append(feature)

        if missing_features:
            raise ValueError(f"Thiếu features: {missing_features}")

        # 4. Chuẩn hóa Label nếu tồn tại
        if "Label" in df.columns:

            df["Label"] = df["Label"].astype("string").str.strip()

            for attack in ["Brute Force", "XSS", "SQL Injection"]:

                df["Label"] = df["Label"].str.replace(
                    rf"^Web Attack.*{attack}$",
                    f"Web Attack - {attack}",
                    regex=True,
                    case=False
                )

        # 5. Thống nhất kiểu dữ liệu features
        df[required_features] = df[required_features].astype("float64")

        # 6. Chuyển Inf thành NaN
        df[required_features] = df[required_features].replace(
            [np.inf, -np.inf],
            np.nan
        )

        # 7. Xóa dòng chứa NaN
        df = df.dropna(subset=required_features)

        # 8. Bỏ qua chunk không còn dữ liệu
        if df.empty:
            continue

        # 9. Tách features và Label
        X = df[required_features]

        if "Label" in df.columns:
            y_true = df["Label"]
        else:
            y_true = None

        has_valid_data = True

        # 10. Trả về dữ liệu của chunk hiện tại
        yield X, y_true

    if not has_valid_data:
        raise ValueError("Không còn dữ liệu hợp lệ để dự đoán!")
if __name__ == "__main__":
    file = input("Nhập đường dẫn 8 file CICIDS2017: ")
    output = input("Đường dẫn lưu file: ")
    preprocessing_train(file,output)