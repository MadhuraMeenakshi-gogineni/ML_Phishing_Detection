
import sys
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

# SHAP and Matplotlib are only needed for explanations. Their absence
# must not prevent the classifier itself from starting.
try:
    import shap
    import matplotlib.pyplot as plt
    SHAP_AVAILABLE = True
    SHAP_IMPORT_ERROR = None
except Exception as exc:
    shap = None
    plt = None
    SHAP_AVAILABLE = False
    SHAP_IMPORT_ERROR = str(exc)

BASE_DIR = Path(__file__).resolve().parent
SRC_DIR = BASE_DIR / "src"

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from combined_feature_extraction import extract_all_features, EXPECTED_FEATURES

try:
    from external_intelligence import extract_statistical_report
except Exception:
    extract_statistical_report = None

MODEL_PATH = BASE_DIR / "models" / "final_phishing_rf_25_verified.pkl"

st.set_page_config(
    page_title="Phishing Website Detection",
    page_icon="🛡️",
    layout="wide"
)


@st.cache_resource
def load_model_package(path_string):
    package = joblib.load(path_string)

    if not isinstance(package, dict) or "model" not in package:
        raise ValueError(
            "The model file must be the dictionary package produced by "
            "train_model_25.py, containing 'model' and 'features'."
        )

    model = package["model"]
    features = package.get("features")

    if features is None:
        raise ValueError("The model package does not contain its feature list.")

    features = list(features)

    if features != EXPECTED_FEATURES:
        raise ValueError(
            "The saved model feature list does not exactly match the "
            "25-feature extraction schema. Retrain/save the model using "
            "the current train_model_25.py feature order."
        )

    if getattr(model, "n_features_in_", None) != 25:
        raise ValueError(
            f"The estimator expects {getattr(model, 'n_features_in_', 'unknown')} "
            "features instead of 25."
        )

    model_features = getattr(model, "feature_names_in_", None)
    if model_features is not None and list(model_features) != features:
        raise ValueError(
            "The estimator's training feature order differs from the package list."
        )

    if not {-1, 1}.issubset(set(model.classes_)):
        raise ValueError("Expected class labels -1 (phishing) and +1 (legitimate).")

    # The experimental candidate stores the phishing decision threshold.
    # Support the common key names used by candidate-package versions.
    threshold = package.get(
        "phishing_threshold",
        package.get(
            "phishing_probability_threshold",
            package.get("threshold", 0.5)
        )
    )
    threshold = float(threshold)

    if not 0.0 < threshold < 1.0:
        raise ValueError(
            f"Invalid phishing probability threshold in model package: {threshold}"
        )

    return model, features, threshold


@st.cache_resource
def load_explainer(_model):
    import shap
    return shap.TreeExplainer(_model)

def show_prediction(model, input_df, phishing_threshold):
    probabilities = model.predict_proba(input_df)[0]
    classes = list(model.classes_)

    # Apply the threshold selected using training-only out-of-fold validation.
    phishing_probability_raw = float(probabilities[classes.index(-1)])
    phishing_probability = phishing_probability_raw * 100
    legitimate_probability = float(probabilities[classes.index(1)]) * 100
    prediction = -1 if phishing_probability_raw >= phishing_threshold else 1

    st.divider()
    st.header("Prediction result")

    if prediction == -1:
        st.error("⚠️ PHISHING WEBSITE DETECTED")
    else:
        st.success("✅ LEGITIMATE WEBSITE")

    # Risk level is a presentation label derived from the model's
    # phishing probability; it is not a separate trained model output.
    if phishing_probability < 25:
        risk_level = "Low"
        risk_message = "The model estimates a low phishing risk."
        risk_display = st.success
    elif phishing_probability < 50:
        risk_level = "Medium"
        risk_message = "The model estimates a medium phishing risk."
        risk_display = st.info
    elif phishing_probability < 75:
        risk_level = "High"
        risk_message = "The model estimates a high phishing risk."
        risk_display = st.warning
    else:
        risk_level = "Critical"
        risk_message = "The model estimates a critical phishing risk."
        risk_display = st.error

    col1, col2, col3 = st.columns(3)
    col1.metric("Phishing probability", f"{phishing_probability:.2f}%")
    col2.metric("Legitimate probability", f"{legitimate_probability:.2f}%")
    col3.metric("Risk level", risk_level)
    risk_display(risk_message)
    st.caption(
        f"Classification threshold: {phishing_threshold * 100:.2f}% phishing probability. "
        "Risk level is a separate probability-based display band."
    )
    return prediction


def show_shap(model, explainer, input_df, feature_names):
    st.subheader("Why did the model make this prediction?")

    if not SHAP_AVAILABLE or explainer is None:
        st.warning(
            "Prediction is available, but SHAP explanations are disabled "
            f"because SHAP could not be loaded: {SHAP_IMPORT_ERROR}"
        )
        return

    try:
        explanation = explainer(input_df)
        values = explanation.values
        phishing_index = list(model.classes_).index(-1)

        # SHAP output shape differs between versions.
        if isinstance(values, list):
            class_values = values[phishing_index][0]
        elif getattr(values, "ndim", 0) == 3:
            class_values = values[0, :, phishing_index]
        elif getattr(values, "ndim", 0) == 2:
            # Older SHAP versions can return a single class matrix.
            class_values = values[0]
        else:
            st.info(f"SHAP returned an unsupported shape: {getattr(values, 'shape', None)}")
            return

        if len(class_values) != len(feature_names):
            st.warning("SHAP output does not match the 25 model features.")
            return

        shap_df = pd.DataFrame({
            "Feature": feature_names,
            "SHAP value": class_values
        })
        shap_df["Absolute impact"] = shap_df["SHAP value"].abs()
        shap_df = shap_df.sort_values(
            "Absolute impact", ascending=False
        ).head(10)

        st.dataframe(
            shap_df[["Feature", "SHAP value"]],
            width="stretch"
        )

        fig, ax = plt.subplots(figsize=(9, 5))
        ax.barh(shap_df["Feature"], shap_df["SHAP value"])
        ax.axvline(0, linewidth=0.8)
        ax.set_xlabel("SHAP contribution")
        ax.set_title("Top feature contributions for the phishing class")
        ax.invert_yaxis()
        st.pyplot(fig)
        plt.close(fig)

        st.caption(
            "SHAP explains the model's output; it does not independently "
            "verify whether a website is malicious."
        )
    except Exception as exc:
        st.warning(f"Prediction succeeded, but SHAP explanation failed: {exc}")


st.title("🛡️ Phishing Website Detection System")
st.write(
    "25-feature Random Forest classification with manual feature input, "
    "automatic website feature extraction, and optional SHAP explanations."
)

if not MODEL_PATH.exists():
    st.error(f"Model file not found: {MODEL_PATH}")
    st.info(
        "Run train_phishing_model_25_improved.py from the project root. "
        "It should create models/experimental_phishing_rf_25_candidate.pkl. "
        "Your original final_phishing_rf_25.pkl remains unchanged as a backup."
    )
    st.stop()

try:
    model, model_features, phishing_threshold = load_model_package(str(MODEL_PATH))
except Exception as exc:
    st.error(f"Could not load the 25-feature model: {exc}")
    st.stop()

if not SHAP_AVAILABLE:
    st.warning(
        "The classifier is available, but SHAP explanations are disabled: "
        + str(SHAP_IMPORT_ERROR)
    )

manual_tab, automatic_tab = st.tabs([
    "📝 Manual feature prediction",
    "🌐 Automatic URL detection"
])

with manual_tab:
    st.header("Manual website feature prediction")
    st.caption(
        "Choose values using the same -1, 0, +1 encoding as the training dataset."
    )

    with st.form("manual_25_feature_form"):
        selected = {}
        columns = st.columns(2)
        for idx, feature in enumerate(model_features):
            with columns[idx % 2]:
                selected[feature] = st.selectbox(
                    feature.replace("_", " "),
                    options=[-1, 0, 1],
                    index=1,
                    key=f"manual_{idx}"
                )

        submitted = st.form_submit_button(
            "🔍 Predict",
                width="stretch"
        )

    if submitted:
        manual_df = pd.DataFrame(
            [[selected[name] for name in model_features]],
            columns=model_features
        )
        try:
            show_prediction(model, manual_df, phishing_threshold)
            st.subheader("Input features")
            st.dataframe(manual_df, width="stretch")
            show_shap(model, load_explainer(model), manual_df, model_features)
        except Exception as exc:
            st.error(f"Prediction failed: {exc}")

with automatic_tab:
    st.header("Automatic website URL detection")
    st.warning(
        "The application will not guess missing feature values. If a required "
        "feature cannot be extracted, automatic prediction will be stopped."
    )

    url = st.text_input(
        "Website URL",
        placeholder="https://www.example.com"
    )
    analyze = st.button("🌐 Analyze website", width="stretch")

    if analyze:
        if not url.strip():
            st.warning("Please enter a URL.")
        else:
            # Check threat intelligence FIRST. This can still identify a URL
            # when the Ethernet gateway prevents webpage fetching.
            feed_result = None
            if extract_statistical_report is not None:
                try:
                    with st.spinner("Checking the current OpenPhish feed..."):
                        feed_result = extract_statistical_report(url.strip())
                    if feed_result == -1:
                        st.error("🚨 CONFIRMED PHISHING: URL is present in the current OpenPhish feed.")
                        st.info(
                            "The URL matched the external phishing feed. "
                            "This result does not depend on webpage fetching."
                        )
                        st.stop()
                    elif feed_result == 1:
                        st.info(
                            "OpenPhish: URL was not found in the current feed. "
                            "Absence from this feed does NOT prove the site is legitimate."
                        )
                    else:
                        st.warning("OpenPhish check unavailable; continuing with webpage analysis.")
                except Exception as feed_exc:
                    st.warning(f"OpenPhish check unavailable: {feed_exc}")
            else:
                st.warning("OpenPhish threat-feed check is not configured.")

            try:
                with st.spinner("Extracting URL, webpage and domain features..."):
                    extracted, final_url, redirect_count = extract_all_features(
                        url.strip()
                    )

                st.write("Final URL:", final_url)
                st.write("HTTP redirect count:", redirect_count)

                missing = [
                    name for name in model_features if name not in extracted
                ]
                unavailable = [
                    name for name in model_features
                    if name in extracted and extracted[name] is None
                ]

                st.subheader("Extracted model features")
                st.dataframe(
                    pd.DataFrame({
                        "Feature": model_features,
                        "Value": [extracted.get(name) for name in model_features]
                    }),
                    width="stretch"
                )

            
                if missing:
                    st.error(
                        "Required model features are not implemented: "
                        + ", ".join(missing)
                    )

                elif unavailable:
                    whois_features = {
                        "Domain_registeration_length",
                        "age_of_domain"
                    }

                    if set(unavailable) != whois_features:
                        st.error(
                            "Prediction stopped because these features "
                            "are unavailable: " + ", ".join(unavailable)
                        )

                    else:
                        invalid = [
                            name for name in model_features
                            if name not in unavailable
                            and extracted[name] not in (-1, 0, 1)
                        ]

                        if invalid:
                            st.error(
                                "Invalid feature encoding for: "
                                + ", ".join(invalid)
                            )
                        else:
                            st.warning(
                                "WHOIS registration information is unavailable. "
                                "Running a four-scenario sensitivity analysis "
                                "instead of assuming actual domain dates."
                            )

                            scenarios = [
                                (-1, -1),
                                (-1, 1),
                                (1, -1),
                                (1, 1)
                            ]

                            scenario_results = []
                            phishing_index = list(model.classes_).index(-1)

                            for registration_value, age_value in scenarios:
                                scenario_features = extracted.copy()

                                scenario_features[
                                    "Domain_registeration_length"
                                ] = registration_value

                                scenario_features["age_of_domain"] = age_value

                                scenario_df = pd.DataFrame(
                                    [[scenario_features[name]
                                      for name in model_features]],
                                    columns=model_features
                                )

                                probabilities = model.predict_proba(
                                    scenario_df
                                )[0]

                                phishing_probability = float(
                                    probabilities[phishing_index]
                                )

                                prediction = (
                                    -1 if phishing_probability >= phishing_threshold
                                    else 1
                                )

                                scenario_results.append({
                                    "Registration length": registration_value,
                                    "Domain age": age_value,
                                    "Phishing probability (%)":
                                        round(phishing_probability * 100, 2),
                                    "Classification":
                                        "Phishing" if prediction == -1
                                        else "Legitimate",
                                    "Prediction": prediction
                                })

                            st.subheader("WHOIS sensitivity analysis")

                            results_df = pd.DataFrame(scenario_results)

                            st.dataframe(
                                results_df.drop(columns=["Prediction"]),
                                width="stretch"
                            )

                            predictions = {
                                result["Prediction"]
                                for result in scenario_results
                            }

                            probabilities = [
                                result["Phishing probability (%)"]
                                for result in scenario_results
                            ]

                            st.caption(
                                f"Phishing probability range: "
                                f"{min(probabilities):.2f}%–"
                                f"{max(probabilities):.2f}%"
                            )

                            if len(predictions) == 1:
                                stable_label = (
                                    "Phishing" if -1 in predictions
                                    else "Legitimate"
                                )

                                st.success(
                                    "Classification is stable across all "
                                    f"four WHOIS scenarios: {stable_label}."
                                )
                            else:
                                st.error(
                                    "INCONCLUSIVE: The classification changes "
                                    "across WHOIS scenarios. No final prediction "
                                    "is made."
                                )

                            st.info(
                                "These are hypothetical feature scenarios, "
                                "not verified domain registration dates. "
                                "The sensitivity result should not be treated "
                                "as a confirmed classification."
                            )

                else:
                    input_df = pd.DataFrame(
                        [[extracted[name] for name in model_features]],
                        columns=model_features
                    )

                    invalid = [
                        name for name in model_features
                        if extracted[name] not in (-1, 0, 1)
                    ]

                    if invalid:
                        st.error(
                            "Extracted values do not use the expected "
                            "-1/0/+1 encoding for: " + ", ".join(invalid)
                        )
                    else:
                        show_prediction(
                            model, input_df, phishing_threshold
                        )

                        show_shap(
                            model, load_explainer(model),
                            input_df, model_features
                        )
    

            except Exception as exc:
                error_message = str(exc)
                error_lower = error_message.lower()
                blocked_indicators = (
                    "non-standard port",
                    "private or non-public network address",
                    "unable to resolve website hostname",
                    "network is unreachable",
                    "connection refused",
                    "connection reset",
                    "proxy",
                )

                if any(indicator in error_lower for indicator in blocked_indicators):
                    st.error("🛡️ NETWORK / SECURITY GATEWAY BLOCKED ANALYSIS")
                    st.warning(
                        "The network prevented the application from retrieving "
                        "the webpage (for example, by redirecting it to a private "
                        "filtering gateway). This is not evidence that the "
                        "submitted website itself is phishing."
                    )
                    st.code(error_message)
                    st.info(
                        "No Random Forest prediction was made because all "
                        "25 required features were not available. OpenPhish "
                        "was checked separately above; a URL absent from that "
                        "feed is not thereby legitimate."
                    )
                else:
                    st.error(f"Website analysis failed: {error_message}")
                    st.info(
                        "A failed fetch or feature extraction does not by itself "
                        "mean the website is phishing. No prediction is made "
                        "when required analysis fails."
                    )

st.divider()
st.caption(
    "Machine Learning-Based Phishing Website Detection | "
    "25-feature Random Forest | SHAP Explainability"
)