"""
core/hash_map.py
----------------
Custom hash map for storing phishing keyword patterns and weights.
Does NOT use Python's built-in dict at any point.
Internal storage: fixed-size array (Python list) of bucket chains.
Hash function: polynomial rolling hash, multiplier=31, prime table size=1013.
Collision resolution: separate chaining.
Complexity: O(1) average insert/lookup, O(size+count) for key iteration.
"""


class PatternHashMap:
    """
    User-defined hash map for phishing pattern storage.
    Implements insert, lookup, delete, and key iteration without using dict.
    """

    def __init__(self, size: int = 1013):
        """
        Initialise hash map with prime-sized bucket array.

        Args:
            size: Number of buckets. Should be prime for uniform distribution.
                  Default 1013 is prime — reduces clustering vs power-of-2 sizes.

        Raises:
            ValueError: If size is less than 1.
        """
        if size < 1:
            raise ValueError("Hash map size must be a positive integer")
        self.size = size
        self.buckets = [[] for _ in range(size)]   # Array of bucket chains
        self._count = 0

    def _hash(self, key: str) -> int:
        """
        Polynomial rolling hash function.
        Formula: h = (h * 31 + ord(char)) mod size, for each char in key.

        Args:
            key: String key to hash.

        Returns:
            Integer bucket index in range [0, size-1].

        Time complexity: O(len(key)).
        Space complexity: O(1).
        """
        h = 0
        for ch in key:
            h = (h * 31 + ord(ch)) % self.size
        return h

    def insert(self, key: str, weight: float) -> None:
        """
        Insert or update a key-weight pair.
        If key exists in bucket chain: updates weight in place.
        If key is new: appends new [key, weight] pair to chain.

        Args:
            key:    Pattern string to store.
            weight: Associated detection weight (float).

        Time complexity: O(1) average, O(n) worst case.
        """
        idx = self._hash(key)
        for item in self.buckets[idx]:      # Scan chain for existing key
            if item[0] == key:
                item[1] = weight            # Update weight in place
                return
        self.buckets[idx].append([key, weight])   # New entry
        self._count += 1

    def lookup(self, key: str) -> float:
        """
        Retrieve weight for a key.
        Returns 0.0 if key not found — safe default for scoring.

        Args:
            key: Pattern string to look up.

        Returns:
            Float weight, or 0.0 if key not present.

        Time complexity: O(1) average.
        """
        idx = self._hash(key)
        for item in self.buckets[idx]:
            if item[0] == key:
                return item[1]
        return 0.0

    def delete(self, key: str) -> bool:
        """
        Remove a key-weight pair from the map.

        Args:
            key: Pattern string to remove.

        Returns:
            True if deleted, False if key was not found.

        Time complexity: O(1) average.
        """
        idx = self._hash(key)
        chain = self.buckets[idx]
        for i, item in enumerate(chain):
            if item[0] == key:
                chain.pop(i)
                self._count -= 1
                return True
        return False

    def keys(self):
        """
        Generator yielding all stored keys.
        Used during pattern matching phase to iterate all patterns.

        Yields:
            Each stored key string.

        Time complexity: O(size + count). Space: O(1) — generator, not list.
        """
        for bucket in self.buckets:
            for item in bucket:
                yield item[0]

    def load_factor(self) -> float:
        """Return current load factor (count / size). For monitoring."""
        return self._count / self.size

    def __len__(self) -> int:
        """Return number of stored key-weight pairs. O(1)."""
        return self._count

    def __repr__(self) -> str:
        return f"PatternHashMap(size={self.size}, count={self._count}, load={self.load_factor():.4f})"
