"""
core/score_list.py
------------------
User-defined singly linked list for accumulating phishing feature scores.
Does NOT use Python's built-in list as primary storage.
Each node stores: feature name, raw value, weight, contribution score.
Maintains a tail pointer for O(1) append.
Complexity: O(1) append, O(n) iterate/total, where n <= 18 features.
"""


class ScoreNode:
    """
    Node in the WeightedScoreLinkedList.
    Uses __slots__ to reduce memory overhead.
    """

    __slots__ = ["name", "value", "weight", "contribution", "next"]

    def __init__(self, name: str, value, weight: float, contribution: float):
        """
        Initialise a score node.

        Args:
            name:         Feature identifier string (e.g. 'ip_as_host').
            value:        Raw value that triggered the feature (e.g. 1 or URL length).
            weight:       Feature weight as configured in PhishingDetector.
            contribution: Computed weighted score contribution.
        """
        self.name = name
        self.value = value
        self.weight = weight
        self.contribution = contribution
        self.next = None    # Pointer to next node in chain


class WeightedScoreLinkedList:
    """
    Singly linked list with O(1) append via maintained tail pointer.
    Used to accumulate feature score contributions during URL analysis.
    """

    def __init__(self):
        """Initialise empty linked list with head and tail pointers."""
        self._head = None
        self._tail = None     # Tail pointer — enables O(1) append
        self._size = 0

    def append(self, name: str, value, weight: float, contribution: float) -> None:
        """
        Append a new score node to the end of the list.

        Args:
            name:         Feature identifier string.
            value:        Raw triggering value.
            weight:       Feature weight.
            contribution: Weighted score contribution.

        Time complexity: O(1) — tail pointer maintained.
        """
        node = ScoreNode(name, value, weight, contribution)
        if self._head is None:          # Empty list
            self._head = node
            self._tail = node
        else:
            self._tail.next = node      # Link from current tail
            self._tail = node           # Advance tail pointer
        self._size += 1

    def total_score(self) -> float:
        """
        Sum all contribution values across all nodes.

        Returns:
            Total weighted score as a float.

        Time complexity: O(n) traversal.
        """
        total = 0.0
        curr = self._head
        while curr:
            total += curr.contribution
            curr = curr.next
        return total

    def to_list(self) -> list:
        """
        Convert linked list to Python list of dicts for GUI rendering.
        Called once per analysis for the results breakdown display.

        Returns:
            List of dicts with keys: name, value, weight, contribution.

        Time complexity: O(n) traversal.
        """
        result = []
        curr = self._head
        while curr:
            result.append({
                "name": curr.name,
                "value": curr.value,
                "weight": curr.weight,
                "contribution": round(curr.contribution, 2),
            })
            curr = curr.next
        return result

    def clear(self) -> None:
        """Reset the list to empty. O(1)."""
        self._head = None
        self._tail = None
        self._size = 0

    def __len__(self) -> int:
        """Return number of nodes. O(1)."""
        return self._size

    def __iter__(self):
        """Iterate over nodes. Makes list usable in for loops."""
        curr = self._head
        while curr:
            yield curr
            curr = curr.next

    def __repr__(self) -> str:
        return f"WeightedScoreLinkedList(size={self._size}, total={self.total_score():.2f})"
