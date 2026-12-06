import yaml
import os
import sys
from pathlib import Path

def load_config(config_path="config.yaml"):
    """
    Load configuration from yaml file.
    If not found, returns None or specific default/error logic.
    """
    target = config_path
    if not os.path.isabs(target) and not os.path.exists(target):
        try:
            from core.paths import runtime_root
            alt = runtime_root() / target
            if alt.exists():
                target = str(alt)
        except Exception:
            pass
    if not os.path.exists(target):
        return None
    
    try:
        with open(target, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    except Exception as e:
        print(f"Error loading config file: {e}")
        return None

def validate_config(config):
    """
    Validate essential config keys.
    """
    required = ["clash_api_url", "yaml_path"]
    missing = [k for k in required if k not in config or not config[k]]
    
    if missing:
        print(f"Missing required config fields: {', '.join(missing)}")
        return False
    
    if not os.path.exists(config['yaml_path']):
        print(f"Config Error: Target YAML file not found at {config['yaml_path']}")
        return False
        
    return True
