import pandas as pd

def rule_ddos(X):

    # 1. Gói phản hồi trung bình lớn, gói gửi đi nhỏ
    cond1 = (
        (X["Bwd Packet Length Mean"] > 1933.48) &
        (X["Fwd Packet Length Max"] <= 41.0) &
        (X["Fwd Packet Length Mean"] > 6.42)
    )

    # 2. Gửi nhiều gói dữ liệu đến cổng dịch vụ nhưng không có gói phản hồi
    cond2 = (
        (X["Bwd Packet Length Mean"] <= 1933.48) &
        (X["Subflow Bwd Packets"] <= 0.5) &
        (X["act_data_pkt_fwd"] > 2.5) &
        (X["Destination Port"] <= 108.5)
    )

    # 3. Kích thước gói trung bình lớn nhưng tổng byte gửi đi nhỏ
    cond3 = (
        (X["Bwd Packet Length Mean"] <= 1933.48) &
        (X["Subflow Bwd Packets"] > 0.5) &
        (X["Average Packet Size"] > 1162.69) &
        (X["Subflow Fwd Bytes"] <= 144.0)
    )

    mask = (cond1 | cond2 | cond3).astype(bool)

    return mask


def rule_hulk(X):

    # 1. Thời gian Idle dài, độ lệch chuẩn gói phản hồi lớn, Active ngắn
    cond1 = (
        (X["Idle Mean"] > 81597272.0) &
        (X["Init_Win_bytes_backward"] > 232.0) &
        (X["Bwd Packet Length Std"] > 1083.95) &
        (X["Active Max"] <= 66518.0)
    )

    # 2. Luồng ngắt kết nối bất thường (có cờ FIN, không có ACK) tới cổng web
    cond2 = (
        (X["Idle Mean"] <= 81597272.0) &
        (X["FIN Flag Count"] > 0.5) &
        (X["Destination Port"] <= 109.5) &
        (X["ACK Flag Count"] <= 0.5)
    )

    mask = (cond1 | cond2).astype(bool)

    return mask


def rule_goldeneye(X):

    # 1. Tổng byte phản hồi rơi vào vùng đặc trưng của GoldenEye với ít gói Bwd
    cond1 = (
        (X["Flow IAT Min"] <= 8044286.0) &
        (X["Subflow Bwd Bytes"] > 11631.5) &
        (X["Subflow Bwd Packets"] <= 8.5) &
        (X["Total Length of Bwd Packets"] <= 11766.0)
    )

    # 2. Khoảng cách giữa các gói (IAT Min) và thời gian Idle đều dài
    cond2 = (
        (X["Flow IAT Min"] > 8044286.0) &
        (X["Idle Max"] > 9717421.5) &
        (X["Fwd Header Length"] > 62.0)
    )

    # 3. IAT trung bình rất lớn kèm kích thước gói gửi đi trung bình đáng kể
    cond3 = (
        (X["Flow IAT Min"] <= 8044286.0) &
        (X["Subflow Bwd Bytes"] <= 11631.5) &
        (X["Flow IAT Mean"] > 48300000.0) &
        (X["Fwd Packet Length Mean"] > 89.75)
    )

    mask = (cond1 | cond2 | cond3).astype(bool)

    return mask


def rule_slowloris(X):

    # 1. Biến động thời gian Active cao, Bwd IAT trung bình dài, gói ít biến thiên
    cond1 = (
        (X["Active Std"] > 4527683.5) &
        (X["Bwd IAT Mean"] > 23150000.0) &
        (X["Packet Length Std"] <= 158.59)
    )

    # 2. Bwd IAT tối thiểu cực dài kèm cờ PSH ở chiều gửi đi (giữ kết nối chậm)
    cond2 = (
        (X["Active Std"] <= 4527683.5) &
        (X["Bwd IAT Min"] > 99988196.0) &
        (X["Fwd PSH Flags"] > 0.5)
    )

    mask = (cond1 | cond2).astype(bool)

    return mask


def rule_slowhttptest(X):

    # 1. Thời gian Active nằm trong khoảng đặc trưng, hướng tới cổng web, IAT biến động mạnh
    cond1 = (
        (X["Active Min"] > 7001473.0) &
        (X["Destination Port"] <= 101.5) &
        (X["Flow IAT Std"] > 11892850.0) &
        (X["Active Max"] <= 7015808.5)
    )

    # 2. Độ lệch chuẩn Bwd IAT rất lớn kèm độ lệch chuẩn gói Fwd cao
    cond2 = (
        (X["Active Min"] <= 7001473.0) &
        (X["Bwd IAT Std"] > 72258788.0) &
        (X["Fwd Packet Length Std"] > 147.25)
    )

    # 3. Gói tối thiểu lớn nhưng tổng dữ liệu gửi đi nhỏ
    cond3 = (
        (X["Active Min"] <= 7001473.0) &
        (X["Bwd IAT Std"] <= 72258788.0) &
        (X["Min Packet Length"] > 354.0) &
        (X["Total Length of Fwd Packets"] <= 906.0)
    )

    mask = (cond1 | cond2 | cond3).astype(bool)

    return mask