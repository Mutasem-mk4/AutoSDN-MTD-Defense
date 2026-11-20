"""Ryu loader entry point for the model-driven OpenFlow controller."""
from controller.openflow_app import AutoSDNController as ModelController


class AutoSDNController(ModelController):
    """Define the application in the module selected by ryu-manager."""
