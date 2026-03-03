import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import pickle

# ===============================
# Load Dataset
# ===============================
data = pd.read_csv("dataset.csv")

# Separate features and label
X = data.drop("label", axis=1)
y = data["label"]

# Split dataset into training and testing
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ===============================
# Create Random Forest Model
# ===============================
model = RandomForestClassifier(
    n_estimators=100,       # number of trees
    max_depth=None,         # no depth limit
    random_state=42
)

# Train the model
model.fit(X_train, y_train)

# ===============================
# Evaluate Model Accuracy
# ===============================
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)

print("Model Accuracy:", round(accuracy * 100, 2), "%")

# ===============================
# Save the Model
# ===============================
pickle.dump(model, open("model.pkl", "wb"))

print("Model trained and saved successfully!")