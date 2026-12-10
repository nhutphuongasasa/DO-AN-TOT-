import pandas as pd

def balance_dataset(input_csv, output_csv):
    print(f"Đang đọc dữ liệu từ: {input_csv}")
    df = pd.read_csv(input_csv)
    
    print("\n--- Số lượng flow ban đầu ---")
    counts_before = df['Category_Label'].value_counts()
    print(counts_before)
    
    # Lấy số lượng của class lớn nhất làm mốc để cân bằng
    max_count = counts_before.max()
    print(f"\nMốc cân bằng: {max_count} flows/class")
    
    df_balanced = pd.DataFrame()
    
    # Duyệt từng class và nhân bản (oversampling)
    for label in df['Category_Label'].unique():
        df_class = df[df['Category_Label'] == label]
        
        # Nếu class ít hơn mốc, lấy mẫu lặp lại (replace=True)
        if len(df_class) < max_count:
            df_class_oversampled = df_class.sample(max_count, replace=True, random_state=42)
        else:
            df_class_oversampled = df_class
            
        df_balanced = pd.concat([df_balanced, df_class_oversampled])
        
    # Xáo trộn lại toàn bộ dữ liệu để tránh bị xếp liền nhau
    df_balanced = df_balanced.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Lưu ra file
    df_balanced.to_csv(output_csv, index=False)
    
    print(f"\n✅ Đã lưu dataset ĐÃ CÂN BẰNG vào: {output_csv}")
    print("\n--- Số lượng flow SAU KHI CÂN BẰNG ---")
    print(df_balanced['Category_Label'].value_counts())
    print(f"\nTổng cộng: {len(df_balanced)} flows")

if __name__ == "__main__":
    balance_dataset('dataset_flows_cicflow.csv', 'dataset_flows_cicflow_balanced.csv')
