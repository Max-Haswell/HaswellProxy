plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "ru.haswell.proxyclient"
    compileSdk = 34

    defaultConfig {
        applicationId = "ru.haswell.proxyclient"
        minSdk = 24
        targetSdk = 33
        versionCode = (project.findProperty("appVersionCode") as String? ?: "1").toInt()
        versionName = (project.findProperty("appVersionName") as String? ?: "1.0")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Подписываемся отладочным ключом: APK ставится на телефон без настройки хранилища.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    // Нарочно без androidx: меньше зависимостей — стабильнее сборка и меньше размер APK.
}
